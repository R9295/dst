#include "DporPass.h"

#include <llvm/ADT/SmallPtrSet.h>
#include <llvm/ADT/SmallVector.h>
#include <llvm/Analysis/CaptureTracking.h>
#include <llvm/Analysis/ValueTracking.h>
#include <llvm/IR/DebugInfoMetadata.h>
#include <llvm/IR/IRBuilder.h>
#include <llvm/IR/InstIterator.h>
#include <llvm/IR/Instructions.h>
#include <llvm/IR/IntrinsicInst.h>
#include <llvm/IR/Module.h>
#include <llvm/Passes/PassBuilder.h>
#if __has_include(<llvm/Plugins/PassPlugin.h>) /* LLVM >= 23 */
#include <llvm/Plugins/PassPlugin.h>
#else
#include <llvm/Passes/PassPlugin.h>
#endif
#include <llvm/Support/raw_ostream.h>

using namespace llvm;

namespace {

/* Keep in sync with dpor_abi.h (GenMC's MemOrdering / RMWBinOp numbering) */
auto ordCode(AtomicOrdering ord) -> unsigned
{
	switch (ord) {
	case AtomicOrdering::NotAtomic:
		return 0; /* plain access: still explored */
	case AtomicOrdering::Unordered:
	case AtomicOrdering::Monotonic:
		return 1;
	case AtomicOrdering::Acquire:
		return 3;
	case AtomicOrdering::Release:
		return 4;
	case AtomicOrdering::AcquireRelease:
		return 5;
	case AtomicOrdering::SequentiallyConsistent:
		return 6;
	}
	return 6;
}

auto rmwCode(AtomicRMWInst::BinOp op) -> int
{
	switch (op) {
	case AtomicRMWInst::Xchg:
		return 0;
	case AtomicRMWInst::Add:
		return 1;
	case AtomicRMWInst::Sub:
		return 2;
	case AtomicRMWInst::And:
		return 3;
	case AtomicRMWInst::Nand:
		return 4;
	case AtomicRMWInst::Or:
		return 5;
	case AtomicRMWInst::Xor:
		return 6;
	case AtomicRMWInst::Max:
		return 7;
	case AtomicRMWInst::Min:
		return 8;
	case AtomicRMWInst::UMax:
		return 9;
	case AtomicRMWInst::UMin:
		return 10;
	default:
		return -1; /* floating-point and wrapping variants */
	}
}

auto where(const Instruction &I) -> std::string
{
	std::string s;
	raw_string_ostream os(s);
	os << I.getFunction()->getName();
	if (const auto &dl = I.getDebugLoc())
		os << " (" << dl->getFilename() << ":" << dl->getLine() << ")";
	return s;
}

class Instrumenter {
public:
	Instrumenter(Module &M, DporStats &stats)
		: M_(M), DL_(M.getDataLayout()), stats_(stats), ctx_(M.getContext())
	{
		auto *i64 = Type::getInt64Ty(ctx_);
		auto *i32 = Type::getInt32Ty(ctx_);
		auto *ptr = PointerType::getUnqual(ctx_);
		auto *vd = Type::getVoidTy(ctx_);
		casRetTy_ = StructType::get(i64, i64);

		load_ = M.getOrInsertFunction("__dpor_load", FunctionType::get(i64, {ptr, i32}, false));
		store_ = M.getOrInsertFunction("__dpor_store",
					       FunctionType::get(vd, {ptr, i64, i32}, false));
		rmw_ = M.getOrInsertFunction("__dpor_rmw",
					     FunctionType::get(i64, {ptr, i64, i32}, false));
		cas_ = M.getOrInsertFunction("__dpor_cas",
					     FunctionType::get(casRetTy_, {ptr, i64, i64, i32}, false));
		alloc_ = M.getOrInsertFunction("__dpor_alloc",
					       FunctionType::get(ptr, {i64, i64}, false));
	}

	void run(Function &F)
	{
		moveEscapingAllocas(F);

		SmallVector<Instruction *, 32> work;
		for (auto &I : instructions(F))
			if (isa<LoadInst>(I) || isa<StoreInst>(I) || isa<AtomicRMWInst>(I) ||
			    isa<AtomicCmpXchgInst>(I))
				work.push_back(&I);
		for (auto *I : work)
			rewrite(*I);
	}

private:
	/* The size of a value in memory if the runtime can carry it in 64 bits, else 0 */
	auto carriedSize(Type *ty) const -> unsigned
	{
		if (!ty->isIntegerTy() && !ty->isPointerTy() && !ty->isFloatTy() && !ty->isDoubleTy())
			return 0;
		auto size = DL_.getTypeStoreSize(ty).getFixedValue();
		return (size == 1 || size == 2 || size == 4 || size == 8) ? size : 0;
	}

	auto toI64(IRBuilder<> &B, Value *v) const -> Value *
	{
		auto *ty = v->getType();
		if (ty->isPointerTy())
			return B.CreatePtrToInt(v, B.getInt64Ty());
		if (ty->isFloatingPointTy())
			v = B.CreateBitCast(v, B.getIntNTy(ty->getPrimitiveSizeInBits()));
		return B.CreateZExt(v, B.getInt64Ty());
	}

	auto fromI64(IRBuilder<> &B, Value *v, Type *ty) const -> Value *
	{
		if (ty->isPointerTy())
			return B.CreateIntToPtr(v, ty);
		if (ty->isFloatingPointTy())
			return B.CreateBitCast(
				B.CreateTrunc(v, B.getIntNTy(ty->getPrimitiveSizeInBits())), ty);
		return B.CreateTrunc(v, ty);
	}

	/* Accesses the pass can prove no other thread sees */
	auto isLocal(Value *pointer) const -> bool
	{
		const auto *obj = getUnderlyingObject(pointer);
		if (isa<AllocaInst>(obj))
			return true; /* escaping ones were moved to the arena beforehand */
		if (const auto *gv = dyn_cast<GlobalVariable>(obj))
			return gv->isThreadLocal() || gv->isConstant();
		if (const auto *ii = dyn_cast<IntrinsicInst>(obj))
			return ii->getIntrinsicID() == Intrinsic::threadlocal_address;
		return false;
	}

	/*
	 * A local whose address escapes may be reached by other threads, so its accesses must
	 * be explored. Stack addresses are reused from call to call, which GenMC (identifying
	 * memory by address) would see as one long-lived object; give such locals fresh
	 * memory from the runtime's per-thread arena instead.
	 */
	void moveEscapingAllocas(Function &F)
	{
		SmallVector<AllocaInst *, 8> escaping;
		for (auto &I : instructions(F))
			if (auto *ai = dyn_cast<AllocaInst>(&I))
				if (PointerMayBeCaptured(ai, /*ReturnCaptures=*/true,
							 /*StoreCaptures=*/true))
					escaping.push_back(ai);

		for (auto *ai : escaping) {
			IRBuilder<> B(ai);
			Value *size = B.getInt64(DL_.getTypeAllocSize(ai->getAllocatedType()));
			if (ai->isArrayAllocation())
				size = B.CreateMul(
					size, B.CreateZExtOrTrunc(ai->getArraySize(), B.getInt64Ty()));
			auto *mem = B.CreateCall(alloc_, {size, B.getInt64(ai->getAlign().value())});
			mem->takeName(ai);

			/* Lifetime markers are only meaningful on allocas */
			SmallVector<Instruction *, 4> dead;
			for (auto *u : ai->users())
				if (auto *ii = dyn_cast<IntrinsicInst>(u))
					if (ii->isLifetimeStartOrEnd())
						dead.push_back(ii);
			for (auto *d : dead)
				d->eraseFromParent();

			ai->replaceAllUsesWith(mem);
			ai->eraseFromParent();
			++stats_.movedAllocas;
		}
	}

	void unsupported(const Instruction &I, const std::string &what)
	{
		stats_.unsupported.push_back(what + " in " + where(I));
	}

	void rewrite(Instruction &I)
	{
		IRBuilder<> B(&I);

		if (auto *li = dyn_cast<LoadInst>(&I)) {
			if (isLocal(li->getPointerOperand())) {
				++stats_.localAccesses;
				return;
			}
			auto size = carriedSize(li->getType());
			if (!size)
				return unsupported(I, "load of a value wider than 8 bytes or an aggregate");
			auto *call = B.CreateCall(
				load_, {li->getPointerOperand(),
					B.getInt32(size | ordCode(li->getOrdering()) << 8)});
			auto *val = fromI64(B, call, li->getType());
			val->takeName(li);
			li->replaceAllUsesWith(val);
			li->eraseFromParent();
			++stats_.loads;
			return;
		}

		if (auto *si = dyn_cast<StoreInst>(&I)) {
			if (isLocal(si->getPointerOperand())) {
				++stats_.localAccesses;
				return;
			}
			auto size = carriedSize(si->getValueOperand()->getType());
			if (!size)
				return unsupported(I, "store of a value wider than 8 bytes or an aggregate");
			B.CreateCall(store_, {si->getPointerOperand(), toI64(B, si->getValueOperand()),
					      B.getInt32(size | ordCode(si->getOrdering()) << 8)});
			si->eraseFromParent();
			++stats_.stores;
			return;
		}

		if (auto *rmw = dyn_cast<AtomicRMWInst>(&I)) {
			if (isLocal(rmw->getPointerOperand())) {
				++stats_.localAccesses;
				return;
			}
			auto size = carriedSize(rmw->getType());
			auto op = rmwCode(rmw->getOperation());
			if (!size || op < 0 ||
			    (rmw->getType()->isFloatingPointTy() && op != 0 /* xchg */))
				return unsupported(I, "atomicrmw with an unsupported operation or type");
			auto *call = B.CreateCall(
				rmw_,
				{rmw->getPointerOperand(), toI64(B, rmw->getValOperand()),
				 B.getInt32(size | ordCode(rmw->getOrdering()) << 8 | unsigned(op) << 16)});
			auto *val = fromI64(B, call, rmw->getType());
			val->takeName(rmw);
			rmw->replaceAllUsesWith(val);
			rmw->eraseFromParent();
			++stats_.rmws;
			return;
		}

		auto *cx = cast<AtomicCmpXchgInst>(&I);
		if (isLocal(cx->getPointerOperand())) {
			++stats_.localAccesses;
			return;
		}
		auto *valTy = cx->getCompareOperand()->getType();
		auto size = carriedSize(valTy);
		if (!size)
			return unsupported(I, "cmpxchg of a value wider than 8 bytes");
		auto *call = B.CreateCall(
			cas_, {cx->getPointerOperand(), toI64(B, cx->getCompareOperand()),
			       toI64(B, cx->getNewValOperand()),
			       B.getInt32(size | ordCode(cx->getSuccessOrdering()) << 8 |
					  ordCode(cx->getFailureOrdering()) << 16 |
					  unsigned(cx->isWeak()) << 24)});
		auto *old = fromI64(B, B.CreateExtractValue(call, 0), valTy);
		auto *ok = B.CreateICmpNE(B.CreateExtractValue(call, 1), B.getInt64(0));
		Value *agg = B.CreateInsertValue(PoisonValue::get(cx->getType()), old, 0);
		agg = B.CreateInsertValue(agg, ok, 1);
		agg->takeName(cx);
		cx->replaceAllUsesWith(agg);
		cx->eraseFromParent();
		++stats_.cmpxchgs;
	}

	Module &M_;
	const DataLayout &DL_;
	DporStats &stats_;
	LLVMContext &ctx_;
	StructType *casRetTy_ = nullptr;
	FunctionCallee load_, store_, rmw_, cas_, alloc_;
};

/*
 * GenMC declares some of its internal functions with bare i1/i8 parameters. The runtime
 * implements them in C, whose ABI expects those to arrive extended.
 */
void fixInternalFunctionABI(Module &M)
{
	for (auto &F : M) {
		if (!F.isDeclaration() || !F.getName().starts_with("__VERIFIER_"))
			continue;
		auto needsExt = [](Type *ty) {
			return ty->isIntegerTy() && ty->getIntegerBitWidth() < 32;
		};
		for (auto &arg : F.args())
			if (needsExt(arg.getType()) && !arg.hasAttribute(Attribute::SExt))
				arg.addAttr(Attribute::ZExt);
		if (needsExt(F.getReturnType()) && !F.hasRetAttribute(Attribute::SExt))
			F.addRetAttr(Attribute::ZExt);
		for (auto *u : F.users()) {
			auto *cb = dyn_cast<CallBase>(u);
			if (!cb || cb->getCalledFunction() != &F)
				continue;
			for (unsigned i = 0; i < cb->arg_size(); ++i)
				if (needsExt(cb->getArgOperand(i)->getType()) &&
				    !cb->paramHasAttr(i, Attribute::SExt))
					cb->addParamAttr(i, Attribute::ZExt);
			if (needsExt(cb->getType()) && !cb->hasRetAttr(Attribute::SExt))
				cb->addRetAttr(Attribute::ZExt);
		}
	}
}

/*
 * The program is one module by now. Its entry point becomes __dpor_main (the runtime owns
 * `main`); everything else is made internal so that the stand-ins GenMC's headers and
 * passes define (errno, fprintf, ...) cannot collide with the real libc at link time.
 */
auto prepareForNativeLink(Module &M) -> bool
{
	auto *entry = M.getFunction("main");
	if (!entry || entry->isDeclaration())
		return false;
	entry->setName("__dpor_main");
	entry->setLinkage(GlobalValue::ExternalLinkage);

	for (auto &F : M) {
		if (F.isDeclaration() || &F == entry)
			continue;
		F.setComdat(nullptr);
		F.setLinkage(GlobalValue::InternalLinkage);
	}
	for (auto &G : M.globals()) {
		if (G.isDeclaration() || G.getName().starts_with("llvm."))
			continue;
		auto name = G.getName();
		if ((name == "stdin" || name == "stdout" || name == "stderr") &&
		    G.getValueType()->isPointerTy() && G.getInitializer()->isNullValue()) {
			/* GenMC's <stdio.h> defines these; use libc's */
			G.setInitializer(nullptr);
			G.setLinkage(GlobalValue::ExternalLinkage);
			G.setDSOLocal(false);
			continue;
		}
		G.setComdat(nullptr);
		G.setLinkage(GlobalValue::InternalLinkage);
	}
	return true;
}

} // namespace

auto DporPass::run(Module &M, ModuleAnalysisManager & /*AM*/) -> PreservedAnalyses
{
	DporStats local;
	auto &stats = stats_ ? *stats_ : local;

	if (!prepareForNativeLink(M))
		report_fatal_error("DporPass: the module does not define main()");

	Instrumenter instr(M, stats);
	for (auto &F : M) {
		if (F.isDeclaration() || F.hasFnAttribute(Attribute::Naked) ||
		    (F.getName().starts_with("__dpor_") && F.getName() != "__dpor_main"))
			continue;
		instr.run(F);
	}
	fixInternalFunctionABI(M);
	return PreservedAnalyses::none();
}

#ifdef DPOR_PASS_PLUGIN
/* opt -load-pass-plugin=DporPass.so -passes=dpor */
extern "C" LLVM_ATTRIBUTE_WEAK auto llvmGetPassPluginInfo() -> ::llvm::PassPluginLibraryInfo
{
	return {LLVM_PLUGIN_API_VERSION, "DporPass", "0.1", [](PassBuilder &PB) {
			PB.registerPipelineParsingCallback(
				[](StringRef name, ModulePassManager &MPM,
				   ArrayRef<PassBuilder::PipelineElement>) {
					if (name != "dpor")
						return false;
					MPM.addPass(DporPass());
					return true;
				});
		}};
}
#endif
