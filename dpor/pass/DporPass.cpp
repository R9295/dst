#include "DporPass.h"

#include <llvm/ADT/SmallPtrSet.h>
#include <llvm/ADT/SmallVector.h>
#include <llvm/Analysis/CaptureTracking.h>
#include <llvm/Analysis/LoopInfo.h>
#include <llvm/IR/Dominators.h>
#include <llvm/IR/IntrinsicsX86.h>
#include <llvm/Analysis/ValueTracking.h>
#include <llvm/Demangle/Demangle.h>
#include <set>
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
#include <llvm/Support/CommandLine.h>
#include <llvm/Support/FileSystem.h>
#include <llvm/Support/raw_ostream.h>
#include <llvm/Transforms/IPO/AlwaysInliner.h>
#include <llvm/Transforms/IPO/GlobalDCE.h>

using namespace llvm;

namespace {

/*
 * Rust mode. The module is a `cargo test` crate linked with the Rust standard library.
 *  - only atomic accesses are explored: Rust code cannot share plain memory between
 *    threads without a data race, which is undefined behaviour anyway
 *  - each #[test] function becomes an entry the runtime can select by name
 *  - the libc calls the standard library builds threads, locks and the heap on are
 *    redirected to the runtime
 */
cl::opt<bool> rustMode("dpor-rust", cl::desc("Instrument a Rust test crate"), cl::init(false));
cl::opt<bool> skipStdInternals(
	"dpor-skip-std-internals",
	cl::desc("Rust: do not explore the standard library's own thread bookkeeping"),
	cl::init(false));
cl::opt<std::string> testsOut("dpor-tests-out",
			      cl::desc("Write the names of the discovered Rust tests to this file"),
			      cl::value_desc("file"));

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
		for (auto &I : instructions(F)) {
			if (rustMode && ((isa<LoadInst>(I) && !cast<LoadInst>(I).isAtomic()) ||
					 (isa<StoreInst>(I) && !cast<StoreInst>(I).isAtomic())))
				continue; /* plain accesses run natively */
			if (isa<LoadInst>(I) || isa<StoreInst>(I) || isa<AtomicRMWInst>(I) ||
			    isa<AtomicCmpXchgInst>(I))
				work.push_back(&I);
		}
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
		/* Rust: plain accesses are not explored, so only locals that are accessed
		 * atomically matter (a lock or parking record living in a stack frame whose
		 * address is handed to other threads) */
		SmallPtrSet<const Value *, 8> atomic;
		if (rustMode)
			for (auto &I : instructions(F)) {
				const Value *ptr = nullptr;
				if (auto *li = dyn_cast<LoadInst>(&I); li && li->isAtomic())
					ptr = li->getPointerOperand();
				else if (auto *si = dyn_cast<StoreInst>(&I); si && si->isAtomic())
					ptr = si->getPointerOperand();
				else if (auto *rmw = dyn_cast<AtomicRMWInst>(&I))
					ptr = rmw->getPointerOperand();
				else if (auto *cx = dyn_cast<AtomicCmpXchgInst>(&I))
					ptr = cx->getPointerOperand();
				if (ptr)
					atomic.insert(getUnderlyingObject(ptr));
			}

		SmallVector<AllocaInst *, 8> escaping;
		for (auto &I : instructions(F))
			if (auto *ai = dyn_cast<AllocaInst>(&I))
				if ((!rustMode || atomic.contains(ai)) &&
				    PointerMayBeCaptured(ai, /*ReturnCaptures=*/true,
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
auto prepareForNativeLink(Module &M, Function *entry) -> bool
{
	if (!entry)
		entry = M.getFunction("main");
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

/* ---- Rust ---------------------------------------------------------------------------- */

struct RustTest {
	std::string name;
	Constant *nameData;
	Function *fn;
};

/*
 * libtest describes each #[test] with a constant TestDescAndFn: among its fields are a
 * pointer to the test's name (followed by its length) and a pointer to a function that
 * runs the test and writes its Result through an sret pointer.
 */
auto discoverRustTests(Module &M) -> std::vector<RustTest>
{
	std::vector<RustTest> tests;
	for (auto &G : M.globals()) {
		if (!G.hasInitializer() || !G.isConstant())
			continue;
		auto *st = dyn_cast<ConstantStruct>(G.getInitializer());
		if (!st)
			continue;
		Function *fn = nullptr;
		GlobalVariable *nameVar = nullptr;
		uint64_t nameLen = 0;
		for (unsigned i = 0; i < st->getNumOperands(); ++i) {
			auto *op = st->getOperand(i)->stripPointerCasts();
			if (auto *f = dyn_cast<Function>(op)) {
				if (!fn && !f->isDeclaration() && f->arg_size() == 1 &&
				    f->hasParamAttribute(0, Attribute::StructRet) &&
				    f->getReturnType()->isVoidTy())
					fn = f;
				continue;
			}
			auto *gv = dyn_cast<GlobalVariable>(op);
			if (nameVar || !gv || !gv->hasInitializer() || i + 1 >= st->getNumOperands())
				continue;
			auto *bytes = dyn_cast<ConstantDataArray>(gv->getInitializer());
			auto *len = dyn_cast<ConstantDataArray>(st->getOperand(i + 1));
			if (!bytes || !bytes->getElementType()->isIntegerTy(8) || !len ||
			    !len->getElementType()->isIntegerTy(8) || len->getNumElements() != 8)
				continue;
			uint64_t n = 0;
			for (unsigned b = 0; b < 8; ++b)
				n |= len->getElementAsInteger(b) << (8 * b);
			if (n == 0 || n > bytes->getNumElements())
				continue;
			nameVar = gv;
			nameLen = n;
		}
		if (!fn || !nameVar)
			continue;
		auto raw = cast<ConstantDataArray>(nameVar->getInitializer())->getRawDataValues();
		tests.push_back({raw.substr(0, nameLen).str(), nameVar, fn});
	}
	std::sort(tests.begin(), tests.end(),
		  [](const RustTest &a, const RustTest &b) { return a.name < b.name; });
	return tests;
}

/* int __dpor_main(argc, argv, envp) { return __dpor_run_rust_test(argc, argv, tests, n); } */
auto buildRustEntry(Module &M, const std::vector<RustTest> &tests) -> Function *
{
	auto &ctx = M.getContext();
	auto *ptr = PointerType::getUnqual(ctx);
	auto *i32 = Type::getInt32Ty(ctx);
	auto *i64 = Type::getInt64Ty(ctx);

	auto *entryTy = StructType::get(ctx, {ptr, i64, ptr});
	std::vector<Constant *> rows;
	for (const auto &t : tests)
		rows.push_back(ConstantStruct::get(
			entryTy, {t.nameData, ConstantInt::get(i64, t.name.size()), t.fn}));
	auto *tableTy = ArrayType::get(entryTy, rows.size());
	auto *table = new GlobalVariable(M, tableTy, true, GlobalValue::InternalLinkage,
					 ConstantArray::get(tableTy, rows), "__dpor_rust_tests");

	if (auto *old = M.getFunction("main"))
		old->setName("__dpor_rust_harness_main"); /* libtest's own driver: unused */

	auto *fn = Function::Create(FunctionType::get(i32, {i32, ptr, ptr}, false),
				    GlobalValue::ExternalLinkage, "main", M);
	auto run = M.getOrInsertFunction("__dpor_run_rust_test",
					 FunctionType::get(i32, {i32, ptr, ptr, i64}, false));
	IRBuilder<> B(BasicBlock::Create(ctx, "entry", fn));
	B.CreateRet(B.CreateCall(run, {fn->getArg(0), fn->getArg(1), table,
				       ConstantInt::get(i64, rows.size())}));
	return fn;
}

/* The standard library reaches the OS through these; the runtime provides stand-ins */
void redirectRustLibcCalls(Module &M)
{
	static const char *const names[] = {"pthread_create", "pthread_join", "pthread_detach",
					    "malloc",	      "calloc",	      "realloc",
					    "free",	      "posix_memalign", "aligned_alloc",
					    "syscall",	      "clock_gettime", "nanosleep",
					    "clock_nanosleep"};
	for (const auto *name : names)
		if (auto *F = M.getFunction(name); F && F->isDeclaration())
			F->setName(std::string("__dpor_") + name);
}

/*
 * Yielding the processor and the spin-loop hint (the pause instruction) say nothing about
 * what a program computes, and the explorer decides the schedule anyway. They are removed
 * so that a loop which only waits is visibly free of side effects.
 */
void dropSchedulingHints(Module &M)
{
	SmallVector<CallBase *, 32> dead;
	auto *yield = M.getFunction("sched_yield");
	for (auto &F : M)
		for (auto &I : instructions(F)) {
			auto *cb = dyn_cast<CallBase>(&I);
			if (!cb || isa<InvokeInst>(cb))
				continue;
			if (cb->getIntrinsicID() == Intrinsic::x86_sse2_pause ||
			    (yield && yield->isDeclaration() && cb->getCalledFunction() == yield))
				dead.push_back(cb);
		}
	for (auto *cb : dead) {
		if (!cb->getType()->isVoidTy())
			cb->replaceAllUsesWith(Constant::getNullValue(cb->getType()));
		cb->eraseFromParent();
	}
}

/*
 * The loop bound (GenMC's -unroll): a thread that goes round a loop more than `bound`
 * times is stopped there, and the explorer reports how many runs that happened in.
 * Only loops that issue explored events are bounded - atomic accesses, or calls that may
 * reach one or a lock, thread or futex operation. Any other loop is ordinary computation
 * the explorer does not see, and bounding it would only cut it short. Calls through
 * pointers are not followed.
 */
auto issuesEvent(const Instruction &I, const SmallPtrSetImpl<const Function *> &eventFuns) -> bool
{
	if (const auto *li = dyn_cast<LoadInst>(&I))
		return li->isAtomic();
	if (const auto *si = dyn_cast<StoreInst>(&I))
		return si->isAtomic();
	if (isa<AtomicRMWInst>(I) || isa<AtomicCmpXchgInst>(I))
		return true;
	if (const auto *cb = dyn_cast<CallBase>(&I))
		if (const auto *callee = cb->getCalledFunction())
			return eventFuns.contains(callee);
	return false;
}

auto boundRustLoops(Module &M, unsigned bound) -> unsigned
{
	SmallPtrSet<const Function *, 32> eventFuns;
	for (auto &F : M) {
		auto name = F.getName();
		if (F.isDeclaration() &&
		    (name.starts_with("__VERIFIER_") || name == "__dpor_pthread_create" ||
		     name == "__dpor_pthread_join" || name == "__dpor_syscall" ||
		     name == "__dpor_futex_mutex_lock"))
			eventFuns.insert(&F);
	}
	for (bool changed = true; changed;) {
		changed = false;
		for (auto &F : M) {
			if (F.isDeclaration() || eventFuns.contains(&F))
				continue;
			for (auto &I : instructions(F))
				if (issuesEvent(I, eventFuns)) {
					eventFuns.insert(&F);
					changed = true;
					break;
				}
		}
	}

	auto &ctx = M.getContext();
	auto *i32 = Type::getInt32Ty(ctx);
	auto kill = M.getOrInsertFunction(
		"__VERIFIER_kill_thread",
		FunctionType::get(Type::getVoidTy(ctx), {Type::getInt1Ty(ctx)}, false));
	unsigned bounded = 0;
	for (auto &F : M) {
		if (F.isDeclaration() || (F.getName().starts_with("__dpor_") && F.getName() != "__dpor_main"))
			continue;
		DominatorTree DT(F);
		LoopInfo LI(DT);
		for (auto *L : LI.getLoopsInPreorder()) {
			auto *header = L->getHeader();
			if (header->isEHPad())
				continue;
			bool events = false;
			for (auto *bb : L->blocks())
				for (auto &I : *bb)
					events |= issuesEvent(I, eventFuns);
			if (!events)
				continue;
			/* As GenMC's LoopUnrollPass: count down from the bound in the header */
			auto *left = PHINode::Create(i32, 2, "dpor.bound", header->begin());
			auto at = header->getFirstInsertionPt();
			auto *dec = BinaryOperator::CreateNSWAdd(left, ConstantInt::getSigned(i32, -1),
								 "dpor.bound.dec", at);
			auto *out = new ICmpInst(at, ICmpInst::ICMP_EQ, left, ConstantInt::get(i32, 0),
						 "dpor.bound.out");
			CallInst::Create(kill, {out}, "", at);
			for (auto *pred : predecessors(header))
				left->addIncoming(L->contains(pred) ? static_cast<Value *>(dec)
								    : ConstantInt::get(i32, bound),
						  pred);
			++bounded;
		}
	}
	return bounded;
}

/*
 * std's futex Mutex spins a hundred times on the lock word before sleeping, which would
 * be a hundred explored loads per contended lock. Its slow path becomes one runtime call
 * that waits for the lock to be free.
 */
auto replaceRustMutexSlowPath(Module &M) -> unsigned
{
	unsigned replaced = 0;
	auto hook = M.getOrInsertFunction(
		"__dpor_futex_mutex_lock",
		FunctionType::get(Type::getVoidTy(M.getContext()),
				  {PointerType::getUnqual(M.getContext())}, false));
	for (auto &F : M) {
		auto name = F.getName();
		if (F.isDeclaration() || !name.contains("5futex") || !name.contains("5Mutex") ||
		    !name.contains("14lock_contended"))
			continue;
		if (F.arg_size() != 1 || !F.getArg(0)->getType()->isPointerTy() ||
		    !F.getReturnType()->isVoidTy()) {
			errs() << "DporPass: warning: unexpected signature of " << name << "\n";
			continue;
		}
		F.deleteBody();
		F.setLinkage(GlobalValue::InternalLinkage);
		IRBuilder<> B(BasicBlock::Create(M.getContext(), "entry", &F));
		B.CreateCall(hook, {F.getArg(0)});
		B.CreateRetVoid();
		++replaced;
	}
	return replaced;
}

/*
 * std::sync::Mutex as a lock GenMC knows about. The futex mutex is inlined wherever it is
 * used, as
 *     lock:    if atomic_compare_exchange(m, 0, 1).is_err() { m.lock_contended() }
 *     unlock:  if atomic_swap(m, 0) == 2 { m.wake() }
 * Each such site is rewritten to the runtime's mutex operations; the slow paths become
 * dead code. Sites that do not have this shape keep the compare-and-swap model
 * (replaceRustMutexSlowPath).
 */
void lowerRustMutexes(Module &M)
{
	auto &ctx = M.getContext();
	auto *i32 = Type::getInt32Ty(ctx);
	auto *ptr = PointerType::getUnqual(ctx);
	auto *hookTy = FunctionType::get(i32, {ptr}, false);
	auto lockFn = M.getOrInsertFunction("__VERIFIER_mutex_lock", hookTy);
	auto trylockFn = M.getOrInsertFunction("__VERIFIER_mutex_trylock", hookTy);
	auto unlockFn = M.getOrInsertFunction("__VERIFIER_mutex_unlock", hookTy);

	auto isFutexMutexFn = [](const Function *F, StringRef method) {
		return F && F->getName().contains("5futex") && F->getName().contains("5Mutex") &&
		       F->getName().contains(method);
	};
	auto calleeStartsWith = [](const CallInst *ci, StringRef prefix) {
		auto *F = ci->getCalledFunction();
		return F && StringRef(llvm::demangle(F->getName().str())).starts_with(prefix);
	};
	auto isConst = [](const Value *v, uint64_t c) {
		auto *ci = dyn_cast<ConstantInt>(v);
		return ci && ci->getZExtValue() == c;
	};
	auto samePtr = [&](Value *a, Value *b) {
		const auto &DL = M.getDataLayout();
		APInt offA(64, 0), offB(64, 0);
		auto *baseA = a->stripAndAccumulateConstantOffsets(DL, offA, true);
		auto *baseB = b->stripAndAccumulateConstantOffsets(DL, offB, true);
		return baseA == baseB && offA == offB;
	};

	unsigned locks = 0, unlocks = 0, trylocks = 0, missed = 0;
	std::set<std::string> missedIn;
	for (auto &F : M) {
		if (F.isDeclaration())
			continue;
		SmallVector<CallInst *, 4> contended, wakes;
		SmallVector<Instruction *, 4> cases, swaps; /* helper calls or bare instructions */
		for (auto &I : instructions(F)) {
			if (auto *cx = dyn_cast<AtomicCmpXchgInst>(&I)) {
				if (cx->getCompareOperand()->getType()->isIntegerTy(32) &&
				    isConst(cx->getCompareOperand(), 0) && isConst(cx->getNewValOperand(), 1))
					cases.push_back(cx);
				continue;
			}
			if (auto *rmw = dyn_cast<AtomicRMWInst>(&I)) {
				if (rmw->getOperation() == AtomicRMWInst::Xchg &&
				    rmw->getType()->isIntegerTy(32) && isConst(rmw->getValOperand(), 0))
					swaps.push_back(rmw);
				continue;
			}
			auto *ci = dyn_cast<CallInst>(&I);
			if (!ci)
				continue;
			if (isFutexMutexFn(ci->getCalledFunction(), "14lock_contended"))
				contended.push_back(ci);
			else if (isFutexMutexFn(ci->getCalledFunction(), "4wake"))
				wakes.push_back(ci);
			else if (calleeStartsWith(ci, "core::sync::atomic::atomic_compare_exchange::<u32>") &&
				 ci->arg_size() >= 3 && isConst(ci->getArgOperand(1), 0) &&
				 isConst(ci->getArgOperand(2), 1))
				cases.push_back(ci);
			else if (calleeStartsWith(ci, "core::sync::atomic::atomic_swap::<u32>") &&
				 ci->arg_size() >= 2 && isConst(ci->getArgOperand(1), 0))
				swaps.push_back(ci);
		}
		auto dem = llvm::demangle(F.getName().str());
		const bool isTryLock = StringRef(dem).starts_with("<std::sync::poison::mutex::Mutex<") &&
				       StringRef(dem).ends_with(">::try_lock");

		/* Operand 0 is the address for the helper calls and for both instructions */
		for (auto *slow : contended) {
			Instruction *cas = nullptr;
			for (auto *c : cases)
				if (samePtr(c->getOperand(0), slow->getArgOperand(0)))
					cas = cas ? slow /* ambiguous */ : c;
			auto *retTy = cas ? dyn_cast<StructType>(cas->getType()) : nullptr;
			if (!cas || cas == slow || !retTy || retTy->getNumElements() != 2) {
				++missed;
				missedIn.insert(llvm::demangle(F.getName().str()));
				continue;
			}
			IRBuilder<> B(cas);
			B.CreateCall(lockFn, {cas->getOperand(0)});
			/* Success: Ok(0) from the helper, { 0, true } from the instruction */
			Constant *ok = Constant::getNullValue(retTy);
			if (isa<AtomicCmpXchgInst>(cas))
				ok = ConstantStruct::get(retTy, {ConstantInt::get(i32, 0),
								 ConstantInt::getTrue(ctx)});
			cas->replaceAllUsesWith(ok);
			cas->eraseFromParent();
			cases.erase(std::find(cases.begin(), cases.end(), cas));
			++locks;
		}
		for (auto *wake : wakes) {
			Instruction *swap = nullptr;
			for (auto *c : swaps)
				if (samePtr(c->getOperand(0), wake->getArgOperand(0)))
					swap = swap ? wake : c;
			if (!swap || swap == wake || !swap->getType()->isIntegerTy(32)) {
				++missed;
				missedIn.insert(llvm::demangle(F.getName().str()));
				continue;
			}
			IRBuilder<> B(swap);
			B.CreateCall(unlockFn, {swap->getOperand(0)});
			swap->replaceAllUsesWith(ConstantInt::get(i32, 1)); /* was locked, no waiters */
			swap->eraseFromParent();
			swaps.erase(std::find(swaps.begin(), swaps.end(), swap));
			++unlocks;
		}
		if (isTryLock && cases.size() == 1) {
			auto *cas = cases[0];
			auto *retTy = dyn_cast<StructType>(cas->getType());
			if (retTy && retTy->getNumElements() == 2) {
				IRBuilder<> B(cas);
				auto *r = B.CreateCall(trylockFn, {cas->getOperand(0)});
				/* helper: { 0 = Ok / 1 = Err, value }; instruction: { old, success } */
				Value *second = r;
				if (isa<AtomicCmpXchgInst>(cas))
					second = B.CreateICmpEQ(r, ConstantInt::get(i32, 0));
				Value *res = B.CreateInsertValue(PoisonValue::get(retTy), r, 0);
				res = B.CreateInsertValue(res, second, 1);
				cas->replaceAllUsesWith(res);
				cas->eraseFromParent();
				++trylocks;
			}
		}
	}
	if (missed)
		errs() << "DporPass: warning: " << missed
		       << " Mutex lock/unlock site(s) did not have the expected shape and keep the "
			  "compare-and-swap model\n";
	for (const auto &name : missedIn)
		errs() << "DporPass:   in " << name << "\n";
	if (!locks || !unlocks)
		errs() << "DporPass: note: no std Mutex use was rewritten (" << locks << " lock, "
		       << unlocks << " unlock, " << trylocks << " try_lock sites)\n";
}

/*
 * Unoptimised Rust reaches every atomic instruction through a chain of small functions in
 * core::sync::atomic (AtomicUsize::load -> atomic_load -> the instruction). Inlining them
 * puts each atomic operation at the place the program wrote it, which is what lets the
 * explorer tell a loop polling one location from unrelated loads.
 */
void inlineRustAtomicHelpers(Module &M, ModuleAnalysisManager &AM)
{
	for (auto &F : M) {
		if (F.isDeclaration())
			continue;
		auto dem = llvm::demangle(F.getName().str());
		StringRef d(dem);
		if (!d.starts_with("core::sync::atomic::") && !d.starts_with("<core::sync::atomic::"))
			continue;
		F.removeFnAttr(Attribute::NoInline);
		F.removeFnAttr(Attribute::OptimizeNone);
		F.addFnAttr(Attribute::AlwaysInline);
	}
	AlwaysInlinerPass().run(M, AM);
}

/*
 * The standard library's own bookkeeping around threads (the thread-id counter, the
 * handles' reference counts, locks around the environment and the stack-guard tables...)
 * is full of atomics. Exploring their interleavings multiplies the state space by
 * thousands without ever changing what the program under test observes.
 *
 * Functions are therefore put into three classes by their path:
 *   Internal  std's runtime machinery: accesses made while one of these is on the stack
 *             run natively (and, with threads being fibers, atomically)
 *   User      code of any crate outside the standard library: always explored, also when
 *             called from an Internal function (a spawned closure, for instance)
 *   Neutral   everything else (core, alloc, std::sync, ...): as their caller
 */
enum class RustClass { Internal, User, Neutral };

auto classifyRustFunction(StringRef mangled) -> RustClass
{
	auto dem = llvm::demangle(mangled.str());
	/* "<a::b::C as x::Y>::f", "<&a::b::C>::f", "a::b::f": find the first path */
	size_t at = 0;
	while (at < dem.size() && !(std::isalpha(static_cast<unsigned char>(dem[at])) || dem[at] == '_'))
		++at;
	for (StringRef kw : {"dyn ", "mut ", "const ", "unsafe ", "extern "})
		if (StringRef(dem).substr(at).starts_with(kw))
			at += kw.size();
	auto path = StringRef(dem).substr(at);
	auto crate = path.take_until([](char c) { return c == ':' || c == '<' || c == ' ' || c == '>'; });
	if (!path.substr(crate.size()).starts_with("::"))
		return RustClass::Neutral; /* a C-style or compiler-generated symbol */

	static const char *const stdFamily[] = {"core", "alloc", "std", "test", "hashbrown",
						"std_detect", "rustc_demangle", "gimli", "addr2line",
						"object", "miniz_oxide", "memchr", "adler2", "libc",
						"cfg_if", "compiler_builtins", "panic_abort",
						"panic_unwind", "unwind", "getopts", "rustc_std_workspace_core",
						"rustc_std_workspace_alloc", "proc_macro"};
	bool isStd = false;
	for (const auto *c : stdFamily)
		isStd |= crate == c;
	if (!isStd)
		return RustClass::User;

	/* Blocking and waking primitives are explored whoever calls them: a wake-up issued
	 * from inside the machinery (a finishing thread unparking its scope's owner) must
	 * be visible to the wait it ends */
	for (StringRef prefix : {"std::sys::sync::", "std::thread::scoped"})
		if (path.starts_with(prefix))
			return RustClass::User;

	static const char *const internal[] = {
		"std::thread::lifecycle", "std::thread::builder",   "std::thread::id",
		"std::thread::current",	  "std::thread::main_thread", "std::thread::spawnhook",
		"std::thread::join_handle", "std::thread::functions::spawn",
		"std::sys::thread::",	  "std::sys::pal::",	    "std::sys::env",
		"std::sys::thread_local", "std::sys::stdio",	    "std::sys::alloc",
		"std::env::",		  "std::rt::",		    "std::panicking::",
		"std::panic::",		  "std::io::",		    "std::alloc::",
		"std::backtrace",	  "test::"};
	for (const auto *prefix : internal)
		if (path.starts_with(prefix))
			return RustClass::Internal;
	return RustClass::Neutral;
}

void markRustRegions(Module &M)
{
	auto &ctx = M.getContext();
	auto *i32 = Type::getInt32Ty(ctx);
	auto *voidTy = Type::getVoidTy(ctx);
	auto internal = M.getOrInsertFunction("__dpor_internal", FunctionType::get(voidTy, {i32}, false));
	auto userEnter = M.getOrInsertFunction("__dpor_user_enter", FunctionType::get(i32, false));
	auto userLeave = M.getOrInsertFunction("__dpor_user_leave", FunctionType::get(voidTy, {i32}, false));

	for (auto &F : M) {
		if (F.isDeclaration() || F.getName().starts_with("__dpor_") || F.getName() == "main" ||
		    F.hasFnAttribute(Attribute::Naked))
			continue;
		auto cls = classifyRustFunction(F.getName());
		if (cls == RustClass::Neutral)
			continue;
		SmallVector<ReturnInst *, 4> rets;
		bool musttail = false;
		for (auto &I : instructions(F)) {
			if (auto *r = dyn_cast<ReturnInst>(&I))
				rets.push_back(r);
			if (auto *c = dyn_cast<CallInst>(&I))
				musttail |= c->isMustTailCall();
		}
		if (musttail)
			continue;
		IRBuilder<> B(&*F.getEntryBlock().getFirstInsertionPt());
		Value *saved = nullptr;
		if (cls == RustClass::Internal)
			B.CreateCall(internal, {B.getInt32(1)});
		else
			saved = B.CreateCall(userEnter);
		for (auto *r : rets) {
			IRBuilder<> RB(r);
			if (cls == RustClass::Internal)
				RB.CreateCall(internal, {RB.getInt32(-1)});
			else
				RB.CreateCall(userLeave, {saved});
		}
	}
}

} // namespace

auto DporPass::run(Module &M, ModuleAnalysisManager &AM) -> PreservedAnalyses
{
	DporStats local;
	auto &stats = stats_ ? *stats_ : local;

	const bool prepare = stage_ != Stage::Instrument, instrument = stage_ != Stage::Prepare;

	if (prepare) {
		Function *entry = nullptr;
		if (rustMode) {
			auto tests = discoverRustTests(M);
			if (tests.empty())
				report_fatal_error("DporPass: no #[test] functions found in the module");
			if (!testsOut.empty()) {
				std::error_code ec;
				raw_fd_ostream out(testsOut, ec);
				if (ec)
					report_fatal_error("DporPass: cannot write the test list");
				for (const auto &t : tests)
					out << t.name << "\n";
			}
			entry = buildRustEntry(M, tests);
			dropSchedulingHints(M);
			redirectRustLibcCalls(M);
			lowerRustMutexes(M);
			replaceRustMutexSlowPath(M);
			inlineRustAtomicHelpers(M, AM);
		}
		if (!prepareForNativeLink(M, entry))
			report_fatal_error("DporPass: the module does not define main()");
		if (rustMode) {
			GlobalDCEPass().run(M, AM);
			if (skipStdInternals)
				markRustRegions(M);
		}
	}
	if (!instrument)
		return PreservedAnalyses::none();

	if (rustMode && unroll_ >= 0)
		boundRustLoops(M, static_cast<unsigned>(unroll_));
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

auto dporRustMode() -> bool { return rustMode; }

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
