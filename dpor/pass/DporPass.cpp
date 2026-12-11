#include "DporPass.h"

#include <llvm/ADT/SmallPtrSet.h>
#include <llvm/ADT/SmallVector.h>
#include <llvm/Analysis/CaptureTracking.h>
#include <llvm/Analysis/LoopInfo.h>
#include <llvm/IR/Dominators.h>
#include <llvm/IR/IntrinsicsX86.h>
#include <llvm/Analysis/ValueTracking.h>
#include <llvm/Demangle/Demangle.h>
#include <map>
#include <set>
#include <tuple>
#include <llvm/IR/DebugInfoMetadata.h>
#include <llvm/IR/IRBuilder.h>
#include <llvm/IR/InlineAsm.h>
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
 *  - atomic accesses and (unless -dpor-skip-na is given) non-atomic accesses are explored
 *    so both concurrency bugs and unsafe/UnsafeCell data races are caught
 *  - each #[test] function becomes an entry the runtime can select by name
 *  - the libc calls the standard library builds threads, locks and the heap on are
 *    redirected to the runtime
 */
cl::opt<bool> rustMode("dpor-rust", cl::desc("Instrument a Rust test crate"), cl::init(false));
cl::opt<bool> skipNa(
	"dpor-skip-na",
	cl::desc("Rust: skip non-atomic load/store instrumentation (disables UnsafeCell race detection)"),
	cl::init(false));
cl::opt<bool> skipStdInternals(
	"dpor-skip-std-internals",
	cl::desc("Rust: do not explore the standard library's own thread bookkeeping"),
	cl::init(false));
cl::opt<std::string> testsOut("dpor-tests-out",
			      cl::desc("Write the names of the discovered Rust tests to this file"),
			      cl::value_desc("file"));
cl::list<std::string> noopFuns(
	"dpor-noop-fun",
	cl::desc("Replace matching functions with an empty no-op body before GlobalDCE (repeatable)"),
	cl::value_desc("name"));
cl::list<std::string> noopThreads(
	"dpor-noop-thread",
	cl::desc("Suppress thread creation (pthread_create) while inside functions matching substr (repeatable)"),
	cl::value_desc("substr"));
cl::opt<std::string> trackFrom(
	"dpor-track-from",
	cl::desc("Defer DPOR snapshot and event tracking until entering the named function"),
	cl::value_desc("fn"));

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

/*
 * True iff a thread-local GlobalVariable's address may escape (be stored to memory,
 * passed to a capturing call, returned, or placed in a global initializer). If so,
 * another thread can access it through the escaped pointer, so accesses to this TLS
 * variable must be explored rather than treated as thread-local.
 */
auto tlsGlobalMayEscape(const GlobalVariable &G) -> bool
{
	SmallVector<const Use *, 16> work;
	SmallPtrSet<const Use *, 32> visited;
	auto enqueue = [&](const Value *V) {
		for (const Use &U : V->uses())
			if (visited.insert(&U).second)
				work.push_back(&U);
	};
	enqueue(&G);
	while (!work.empty()) {
		if (visited.size() > 256)
			return true; /* conservative cap */
		const Use *U = work.pop_back_val();
		const User *user = U->getUser();
		if (const auto *ii = dyn_cast<IntrinsicInst>(user)) {
			if (ii->getIntrinsicID() == Intrinsic::threadlocal_address) {
				if (PointerMayBeCaptured(ii, /*ReturnCaptures=*/true))
					return true;
				continue;
			}
			if (ii->isLifetimeStartOrEnd() || isa<MemIntrinsic>(ii) ||
			    ii->isAssumeLikeIntrinsic())
				continue;
		}
		if (isa<LoadInst>(user) || isa<ICmpInst>(user))
			continue;
		if (isa<StoreInst>(user)) {
			if (U->getOperandNo() != StoreInst::getPointerOperandIndex())
				return true;
			continue;
		}
		if (isa<AtomicRMWInst>(user)) {
			if (U->getOperandNo() != AtomicRMWInst::getPointerOperandIndex())
				return true;
			continue;
		}
		if (isa<AtomicCmpXchgInst>(user)) {
			if (U->getOperandNo() != AtomicCmpXchgInst::getPointerOperandIndex())
				return true;
			continue;
		}
		if (isa<GetElementPtrInst>(user) || isa<BitCastInst>(user) ||
		    isa<AddrSpaceCastInst>(user) || isa<PHINode>(user) || isa<SelectInst>(user)) {
			enqueue(user);
			continue;
		}
		if (const auto *ce = dyn_cast<ConstantExpr>(user)) {
			if (ce->getOpcode() == Instruction::GetElementPtr ||
			    ce->getOpcode() == Instruction::BitCast ||
			    ce->getOpcode() == Instruction::AddrSpaceCast) {
				enqueue(ce);
				continue;
			}
			return true;
		}
		if (const auto *cb = dyn_cast<CallBase>(user)) {
			if (cb->isDataOperand(U) && cb->doesNotCapture(cb->getDataOperandNo(U)))
				continue;
			return true;
		}
		return true;
	}
	return false;
}

class Instrumenter {
public:
	Instrumenter(Module &M, DporStats &stats)
		: M_(M), DL_(M.getDataLayout()), stats_(stats), ctx_(M.getContext())
	{
		for (const auto &G : M.globals())
			if (G.isThreadLocal() && tlsGlobalMayEscape(G))
				escapingTLS_.insert(&G);

		auto *i64 = Type::getInt64Ty(ctx_);
		auto *i32 = Type::getInt32Ty(ctx_);
		auto *ptr = PointerType::getUnqual(ctx_);
		auto *vd = Type::getVoidTy(ctx_);
		casRetTy_ = StructType::get(i64, i64);

		load_ = M.getOrInsertFunction("__dpor_load",
					      FunctionType::get(i64, {ptr, i32, i32}, false));
		store_ = M.getOrInsertFunction("__dpor_store",
					       FunctionType::get(vd, {ptr, i64, i32, i32}, false));
		naLoad_ = M.getOrInsertFunction("__dpor_na_load",
						FunctionType::get(vd, {ptr, i64, i32}, false));
		naStore_ = M.getOrInsertFunction("__dpor_na_store",
						 FunctionType::get(vd, {ptr, i64, i32}, false));
		rmw_ = M.getOrInsertFunction("__dpor_rmw",
					     FunctionType::get(i64, {ptr, i64, i32, i32}, false));
		cas_ = M.getOrInsertFunction(
			"__dpor_cas", FunctionType::get(casRetTy_, {ptr, i64, i64, i32, i32}, false));
		fence_ = M.getOrInsertFunction("__dpor_fence",
					       FunctionType::get(vd, {i32, i32}, false));
		alloc_ = M.getOrInsertFunction("__dpor_alloc",
					       FunctionType::get(ptr, {i64, i64, i32}, false));
		setLoc_ = M.getOrInsertFunction("__dpor_set_loc", FunctionType::get(vd, {i32}, false));
	}

	void emitLocTable()
	{
		if (locs_.empty())
			return;
		auto *ptr = PointerType::getUnqual(ctx_);
		auto *i32 = Type::getInt32Ty(ctx_);
		auto *locTy = StructType::get(ctx_, {ptr, ptr, i32, i32});

		std::map<std::string, Constant *> strCache;
		auto internStr = [&](const std::string &s) -> Constant * {
			if (s.empty())
				return ConstantPointerNull::get(ptr);
			auto [it, ins] = strCache.emplace(s, nullptr);
			if (ins) {
				auto *arr = ConstantDataArray::getString(ctx_, s, /*AddNull=*/true);
				auto *gv = new GlobalVariable(M_, arr->getType(), true,
							      GlobalValue::PrivateLinkage, arr,
							      ".dpor.str");
				gv->setUnnamedAddr(GlobalValue::UnnamedAddr::Global);
				it->second = gv;
			}
			return it->second;
		};

		SmallVector<Constant *, 64> rows;
		rows.reserve(locs_.size());
		for (const auto &[file, func, line] : locs_) {
			rows.push_back(ConstantStruct::get(
				locTy, {internStr(file), internStr(func),
					ConstantInt::get(i32, line), ConstantInt::get(i32, 0)}));
		}
		auto *arrTy = ArrayType::get(locTy, rows.size());
		new GlobalVariable(M_, arrTy, true, GlobalValue::ExternalLinkage,
				   ConstantArray::get(arrTy, rows), "__dpor_locs");
		new GlobalVariable(M_, i32, true, GlobalValue::ExternalLinkage,
				   ConstantInt::get(i32, static_cast<uint32_t>(rows.size())),
				   "__dpor_num_locs");
	}

	void run(Function &F)
	{
		strengthenWeakCASRetryLoops(F);
		moveEscapingAllocas(F);

		const bool instrumentNA = !rustMode || !skipNa;
		SmallVector<Instruction *, 32> work;
		SmallPtrSet<const Instruction *, 32> uninstrumentedStores;
		for (auto &I : instructions(F)) {
			if (!instrumentNA && ((isa<LoadInst>(I) && !cast<LoadInst>(I).isAtomic()) ||
					      (isa<StoreInst>(I) && !cast<StoreInst>(I).isAtomic()) ||
					      isa<MemIntrinsic>(I))) {
				if (isa<StoreInst>(I) || isa<MemTransferInst>(I) || isa<MemSetInst>(I))
					uninstrumentedStores.insert(&I);
				continue; /* plain accesses run natively */
			}
			if (isa<LoadInst>(I) || isa<StoreInst>(I) || isa<AtomicRMWInst>(I) ||
			    isa<AtomicCmpXchgInst>(I) || isa<FenceInst>(I) || isa<MemTransferInst>(I) ||
			    isa<MemSetInst>(I))
				work.push_back(&I);
		}
		for (auto *I : work)
			rewrite(*I, uninstrumentedStores);
		annotateSyncCalls(F);
		stripUnsoundDSA(F, uninstrumentedStores);
	}

private:
	auto locIdOf(const Instruction &I) -> uint32_t
	{
		const DILocation *loc = I.getDebugLoc().get();
		if (!loc)
			return 0;
		/* Walk past inlined GenMC C headers and Rust std/core wrapper frames to report
		 * the caller's source line when available. */
		auto isWrapperFile = [](StringRef f) {
			return f.contains("runtime-include/") || f.contains("/rustc/") ||
			       f.contains("library/core/") || f.contains("library/std/") ||
			       f.contains("library/alloc/");
		};
		const DILocation *cur = loc;
		while (cur && isWrapperFile(cur->getFilename()) && cur->getInlinedAt())
			cur = cur->getInlinedAt();
		if (cur && cur->getLine() != 0 && !cur->getFilename().empty())
			loc = cur;
		if (loc->getLine() == 0)
			return 0;
		std::string file = loc->getFilename().str();
		if (file.empty())
			return 0;
		std::string func;
		if (auto *sp = dyn_cast_or_null<DISubprogram>(loc->getScope()->getSubprogram()))
			func = sp->getName().str();
		if (func.empty())
			func = llvm::demangle(I.getFunction()->getName().str());
		uint32_t line = loc->getLine();
		auto key = std::make_tuple(file, func, line);
		auto [it, ins] = locMap_.emplace(std::move(key), 0);
		if (ins) {
			if (locs_.size() >= 0xffffffU) {
				locMap_.erase(it);
				return 0;
			}
			locs_.push_back(it->first);
			it->second = static_cast<uint32_t>(locs_.size());
		}
		return it->second;
	}

	/* Attach source location before sync/alloc/thread runtime calls that keep standard ABI. */
	void annotateSyncCalls(Function &F)
	{
		SmallVector<CallInst *, 16> calls;
		for (auto &I : instructions(F)) {
			auto *ci = dyn_cast<CallInst>(&I);
			if (!ci)
				continue;
			auto *callee = ci->getCalledFunction();
			if (!callee)
				continue;
			auto n = callee->getName();
			if (n == "__VERIFIER_malloc" || n == "__VERIFIER_malloc_aligned" ||
			    n == "__VERIFIER_free" || n == "__VERIFIER_mutex_init" ||
			    n == "__VERIFIER_mutex_lock" || n == "__VERIFIER_mutex_trylock" ||
			    n == "__VERIFIER_mutex_unlock" || n == "__VERIFIER_mutex_destroy" ||
			    n == "__VERIFIER_mutex_lock_u8" ||
			    n == "__VERIFIER_mutex_trylock_u8" ||
			    n == "__VERIFIER_mutex_unlock_u8" ||
			    n == "__VERIFIER_thread_create" || n == "__VERIFIER_thread_join" ||
			    n == "__VERIFIER_thread_exit" || n == "__dpor_malloc" ||
			    n == "__dpor_calloc" || n == "__dpor_realloc" || n == "__dpor_free" ||
			    n == "__dpor_posix_memalign" || n == "__dpor_aligned_alloc" ||
			    n == "__dpor_pthread_create" || n == "__dpor_pthread_join" ||
			    n == "__dpor_futex_mutex_lock" || n == "__dpor_syscall")
				calls.push_back(ci);
		}
		for (auto *ci : calls) {
			if (uint32_t loc = locIdOf(*ci)) {
				IRBuilder<> B(ci);
				B.CreateCall(setLoc_, {B.getInt32(loc)});
			}
		}
	}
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
			return gv->isConstant() ||
			       (gv->isThreadLocal() && !escapingTLS_.contains(gv));
		if (const auto *ii = dyn_cast<IntrinsicInst>(obj)) {
			if (ii->getIntrinsicID() == Intrinsic::threadlocal_address) {
				const auto *gv = dyn_cast<GlobalVariable>(
					ii->getArgOperand(0)->stripPointerCasts());
				return gv && !escapingTLS_.contains(gv);
			}
		}
		return false;
	}

	/*
	 * Strengthen `cmpxchg weak` to strong when it sits inside a pure retry loop where
	 * a spurious failure (returning old == cmp, ok == false) performs no observable side
	 * effects, cannot exit the loop, and returns to the loop header in the exact same
	 * observable state (including pure-local backoff loops). Without this, GenMC's
	 * WeakCasFailureRevisit explores an unbounded tree of 1, 2, 3, ... consecutive
	 * spurious failures on Rust std's `Once::call`, `RwLock`, `fetch_update`, etc.
	 * Weak CASes outside retry loops or in bounded retry loops stay weak.
	 */
	void strengthenWeakCASRetryLoops(Function &F)
	{
		SmallVector<AtomicCmpXchgInst *, 4> weakCases;
		for (auto &I : instructions(F))
			if (auto *cx = dyn_cast<AtomicCmpXchgInst>(&I); cx && cx->isWeak())
				weakCases.push_back(cx);
		if (weakCases.empty())
			return;

		DominatorTree DT(F);
		LoopInfo LI(DT);

		auto isTrivialEffectFree = [&](const Instruction &I) -> bool {
			if (isa<StoreInst>(I) || isa<AtomicRMWInst>(I) ||
			    isa<AtomicCmpXchgInst>(I) || isa<FenceInst>(I) || isa<MemIntrinsic>(I))
				return false;
			if (const auto *li = dyn_cast<LoadInst>(&I))
				return !li->isVolatile();
			if (const auto *cb = dyn_cast<CallBase>(&I)) {
				if (const auto *ii = dyn_cast<IntrinsicInst>(cb)) {
					auto id = ii->getIntrinsicID();
					return ii->doesNotAccessMemory() ||
					       ii->isLifetimeStartOrEnd() ||
					       ii->isAssumeLikeIntrinsic() ||
					       isa<DbgInfoIntrinsic>(ii) ||
					       id == Intrinsic::x86_sse2_pause;
				}
				if (const auto *callee = cb->getCalledFunction()) {
					auto n = callee->getName();
					if (n == "__VERIFIER_assume_internal" &&
					    cb->arg_size() >= 2) {
						if (auto *ci = dyn_cast<ConstantInt>(
							    cb->getArgOperand(1)))
							return ci->getZExtValue() ==
							       2 /* AssumeType::Spinloop */;
					}
					if (n == "__VERIFIER_spin_start" ||
					    n == "__VERIFIER_loop_begin")
						return true;
				}
				return false;
			}
			return true;
		};

		/* Peel casts and insertvalue/extractvalue round-trips (Rust Result<{tag, old}>). */
		auto unwrapAgg = [](Value *v) -> Value * {
			for (unsigned depth = 0; depth < 12; ++depth) {
				if (auto *ci = dyn_cast<CastInst>(v)) {
					v = ci->getOperand(0);
					continue;
				}
				if (auto *ev = dyn_cast<ExtractValueInst>(v);
				    ev && ev->getNumIndices() == 1) {
					unsigned idx = ev->getIndices()[0];
					Value *agg = ev->getAggregateOperand();
					bool peeled = false;
					while (auto *iv = dyn_cast<InsertValueInst>(agg)) {
						if (iv->getNumIndices() == 1 &&
						    iv->getIndices()[0] == idx) {
							v = iv->getInsertedValueOperand();
							peeled = true;
							break;
						}
						agg = iv->getAggregateOperand();
					}
					if (peeled)
						continue;
				}
				break;
			}
			return v;
		};

		/* Find {failBB, predBB}: the block entered when `cx` fails, and its predecessor. */
		auto findFailBlock = [&](AtomicCmpXchgInst *cx) -> std::pair<BasicBlock *, BasicBlock *> {
			ExtractValueInst *okEv = nullptr;
			for (auto *u : cx->users()) {
				if (auto *ev = dyn_cast<ExtractValueInst>(u);
				    ev && ev->getNumIndices() == 1 && ev->getIndices()[0] == 1) {
					okEv = ev;
					break;
				}
			}
			if (!okEv)
				return {nullptr, nullptr};
			CondBrInst *br = nullptr;
			SmallVector<Value *, 8> work{okEv};
			SmallPtrSet<Value *, 8> seen{okEv};
			while (!work.empty() && !br) {
				Value *cur = work.pop_back_val();
				for (auto *u : cur->users()) {
					if (auto *b = dyn_cast<CondBrInst>(u)) {
						br = b;
						break;
					}
					if (auto *ci = dyn_cast<CastInst>(u);
					    ci && seen.insert(ci).second)
						work.push_back(ci);
				}
			}
			if (!br)
				return {nullptr, nullptr};
			BasicBlock *okBB = br->getSuccessor(0);
			BasicBlock *failBB = br->getSuccessor(1);
			/* Handle inlined atomic_compare_exchange_weak Result merge:
			 * okBB jumps straight to failBB, where a PHI carries 0 (Ok) vs 1 (Err)
			 * and a branch or switch in failBB dispatches on it. */
			if (okBB->getSingleSuccessor() == failBB && okBB->size() <= 2) {
				auto matchTagPhi = [&](Value *v) -> ConstantInt * {
					auto *phi = dyn_cast<PHINode>(unwrapAgg(v));
					if (!phi || phi->getParent() != failBB ||
					    phi->getBasicBlockIndex(okBB) < 0 ||
					    phi->getBasicBlockIndex(br->getParent()) < 0)
						return nullptr;
					auto *vFromOk = dyn_cast<ConstantInt>(
						phi->getIncomingValueForBlock(okBB));
					auto *vFromFail = dyn_cast<ConstantInt>(
						phi->getIncomingValueForBlock(br->getParent()));
					if (vFromOk && vFromFail && vFromOk->isZero() &&
					    !vFromFail->isZero())
						return vFromFail;
					return nullptr;
				};
				if (auto *mbr = dyn_cast<CondBrInst>(failBB->getTerminator())) {
					Value *cond = mbr->getCondition();
					bool invert = false;
					if (auto *ic = dyn_cast<ICmpInst>(cond)) {
						auto pred = ic->getPredicate();
						auto *ci = dyn_cast<ConstantInt>(ic->getOperand(1));
						if (ci && ci->isZero() &&
						    (pred == ICmpInst::ICMP_EQ ||
						     pred == ICmpInst::ICMP_NE)) {
							cond = ic->getOperand(0);
							invert = (pred == ICmpInst::ICMP_EQ);
						}
					}
					if (matchTagPhi(cond))
						return {invert ? mbr->getSuccessor(1)
							       : mbr->getSuccessor(0),
							failBB};
				} else if (auto *sw = dyn_cast<SwitchInst>(failBB->getTerminator())) {
					if (auto *vFromFail = matchTagPhi(sw->getCondition())) {
						auto *want = ConstantInt::get(
							cast<IntegerType>(sw->getCondition()->getType()),
							vFromFail->getZExtValue());
						return {sw->findCaseValue(want)->getCaseSuccessor(),
							failBB};
					}
				}
			}
			return {failBB, br->getParent()};
		};

		/* True if `v` equals extractvalue(cx, 0) (which equals cmp on spurious failure). */
		auto isCasOldVal = [&](Value *v, AtomicCmpXchgInst *cx) -> bool {
			v = unwrapAgg(v);
			if (auto *ev = dyn_cast<ExtractValueInst>(v);
			    ev && ev->getAggregateOperand() == cx && ev->getNumIndices() == 1 &&
			    ev->getIndices()[0] == 0)
				return true;
			return false;
		};

		/* True if `v` transitively depends on `target` via instructions inside `L`. */
		auto dependsOn = [](Value *v, const Value *target, Loop *L) -> bool {
			SmallVector<Value *, 16> work{v};
			SmallPtrSet<Value *, 32> seen;
			while (!work.empty()) {
				Value *cur = work.pop_back_val();
				if (cur == target)
					return true;
				if (!seen.insert(cur).second)
					continue;
				auto *inst = dyn_cast<Instruction>(cur);
				if (!inst || !L->contains(inst))
					continue;
				for (Value *op : inst->operands())
					work.push_back(op);
			}
			return false;
		};

		/* True if `phi` can influence any branch/switch that exits `L`. */
		auto feedsLoopExit = [](PHINode *phi, Loop *L) -> bool {
			SmallVector<const Instruction *, 16> work{phi};
			SmallPtrSet<const Instruction *, 32> seen{phi};
			while (!work.empty()) {
				const Instruction *cur = work.pop_back_val();
				for (const User *u : cur->users()) {
					const auto *ui = dyn_cast<Instruction>(u);
					if (!ui || !L->contains(ui))
						continue;
					if (const auto *br = dyn_cast<CondBrInst>(ui)) {
						for (unsigned i = 0; i < br->getNumSuccessors();
						     ++i)
							if (!L->contains(br->getSuccessor(i)))
								return true;
						continue;
					}
					if (const auto *sw = dyn_cast<SwitchInst>(ui)) {
						for (unsigned i = 0; i < sw->getNumSuccessors();
						     ++i)
							if (!L->contains(sw->getSuccessor(i)))
								return true;
						continue;
					}
					if (seen.insert(ui).second)
						work.push_back(ui);
				}
			}
			return false;
		};

		/* True if `v`, when reached along the failure path `pathBlocks` (from `cx`'s
		 * block to the loop header), preserves the loop state on a spurious failure
		 * (unchanged header PHI `targetPhi`, constant, extractvalue(cx, 0), a pure
		 * reload of loop state on `pathBlocks`, or a loop-local value independent of
		 * `targetPhi` when `targetPhi` cannot exit the loop). */
		auto isPreservedOnFailPath = [&](Value *v, PHINode *targetPhi, AtomicCmpXchgInst *cx,
						 Loop *L,
						 const SmallPtrSetImpl<BasicBlock *> &pathBlocks)
			-> bool {
			const bool canExit = feedsLoopExit(targetPhi, L);
			SmallVector<Value *, 8> work{v};
			SmallPtrSet<Value *, 16> seen;
			while (!work.empty()) {
				Value *cur = work.pop_back_val();
				if (!seen.insert(cur).second)
					continue;
				if (cur == targetPhi || isa<Constant>(cur))
					continue;
				if (auto *li = dyn_cast<LoadInst>(cur)) {
					/* Reloading loop state on the pure failure path (e.g.
					 * mpsc/crossbeam reloading head.index + head.block) reads
					 * the same state on a spurious failure. */
					if (pathBlocks.contains(li->getParent()) && !li->isVolatile())
						continue;
					return false;
				}
				if (auto *ev = dyn_cast<ExtractValueInst>(cur)) {
					if (ev->getNumIndices() != 1 || ev->getIndices()[0] != 0)
						return false;
					Value *agg = ev->getAggregateOperand();
					if (agg == cx)
						continue;
					if (auto *phi = dyn_cast<PHINode>(agg)) {
						bool any = false;
						for (unsigned i = 0; i < phi->getNumIncomingValues();
						     ++i) {
							if (!pathBlocks.contains(
								    phi->getIncomingBlock(i)))
								continue;
							any = true;
							Value *iv = phi->getIncomingValue(i);
							if (iv == cx)
								continue;
							if (auto *ocx =
								    dyn_cast<AtomicCmpXchgInst>(iv);
							    ocx && ocx->isWeak())
								continue;
							return false;
						}
						if (any)
							continue;
					}
					return false;
				}
				if (auto *phi = dyn_cast<PHINode>(cur)) {
					bool restrictToPath = pathBlocks.contains(phi->getParent()) &&
							      phi->getParent() != cx->getParent();
					bool any = false;
					for (unsigned i = 0; i < phi->getNumIncomingValues(); ++i) {
						if (restrictToPath &&
						    !pathBlocks.contains(phi->getIncomingBlock(i)))
							continue;
						any = true;
						work.push_back(phi->getIncomingValue(i));
					}
					if (!any)
						return false;
					continue;
				}
				if (isa<CastInst>(cur)) {
					work.push_back(cast<Instruction>(cur)->getOperand(0));
					continue;
				}
				if (!canExit && !dependsOn(cur, targetPhi, L))
					continue;
				return false;
			}
			return true;
		};

		/* True if a header PHI never influences any loop exit, memory access, or call
		 * (e.g., a pure-local Backoff::step counter). */
		auto isPureLocalBackoffPhi = [&](PHINode *phi, Loop *L) -> bool {
			SmallVector<const Instruction *, 16> work{phi};
			SmallPtrSet<const Instruction *, 32> seen{phi};
			while (!work.empty()) {
				const Instruction *cur = work.pop_back_val();
				for (const User *u : cur->users()) {
					const auto *ui = dyn_cast<Instruction>(u);
					if (!ui)
						return false;
					if (!L->contains(ui))
						return false; /* escapes loop */
					if (isa<StoreInst>(ui) || isa<AtomicRMWInst>(ui) ||
					    isa<AtomicCmpXchgInst>(ui) || isa<ReturnInst>(ui))
						return false;
					if (const auto *br = dyn_cast<CondBrInst>(ui)) {
						/* OK only if neither branch target exits L */
						for (unsigned i = 0; i < br->getNumSuccessors();
						     ++i)
							if (!L->contains(br->getSuccessor(i)))
								return false;
						continue;
					}
					if (isa<SwitchInst>(ui))
						return false;
					if (const auto *cb = dyn_cast<CallBase>(ui)) {
						if (!isTrivialEffectFree(*cb))
							return false;
					}
					if (seen.insert(ui).second)
						work.push_back(ui);
				}
			}
			return true;
		};

		for (auto *cx : weakCases) {
			Loop *L = LI.getLoopFor(cx->getParent());
			if (!L)
				continue;
			BasicBlock *header = L->getHeader();
			auto [failBB, failPred] = findFailBlock(cx);
			if (!failBB || !L->contains(failBB))
				continue;

			/* BFS forward from failBB without crossing header: must stay inside L,
			 * have zero side effects, and reach header along at least one backedge. */
			SmallVector<BasicBlock *, 16> work;
			SmallPtrSet<BasicBlock *, 16> seen;
			SmallVector<BasicBlock *, 4> latches;
			bool ok = true;
			if (failBB == header) {
				latches.push_back(failPred);
			} else {
				seen.insert(failBB);
				work.push_back(failBB);
			}
			while (!work.empty() && ok) {
				BasicBlock *bb = work.pop_back_val();
				for (auto &I : *bb) {
					if (!isTrivialEffectFree(I)) {
						ok = false;
						break;
					}
				}
				if (!ok)
					break;
				auto *term = bb->getTerminator();
				if (term->getNumSuccessors() == 0) {
					ok = false; /* return/unreachable -> exits loop */
					break;
				}
				/* On spurious failure, extractvalue(cx, 0) == cx->getCompareOperand().
				 * If the branch/switch tests that value against a constant (e.g.
				 * `Err(DONE) => return`), follow only the statically taken successor. */
				SmallVector<BasicBlock *, 4> nextSuccs;
				if (auto *cmpCI = dyn_cast<ConstantInt>(cx->getCompareOperand())) {
					if (auto *cbr = dyn_cast<CondBrInst>(term)) {
						if (auto *ic = dyn_cast<ICmpInst>(cbr->getCondition())) {
							Value *lhs = ic->getOperand(0);
							Value *rhs = ic->getOperand(1);
							auto pred = ic->getPredicate();
							ConstantInt *k = nullptr;
							if (isCasOldVal(lhs, cx)) {
								k = dyn_cast<ConstantInt>(rhs);
							} else if (isCasOldVal(rhs, cx)) {
								k = dyn_cast<ConstantInt>(lhs);
								pred = ic->getSwappedPredicate();
							}
							if (k && k->getBitWidth() == cmpCI->getBitWidth()) {
								bool taken = ICmpInst::compare(
									cmpCI->getValue(), k->getValue(),
									pred);
								nextSuccs.push_back(cbr->getSuccessor(
									taken ? 0 : 1));
							}
						}
					} else if (auto *sw = dyn_cast<SwitchInst>(term)) {
						if (isCasOldVal(sw->getCondition(), cx) &&
						    sw->getCondition()->getType() ==
							    cmpCI->getType()) {
							nextSuccs.push_back(
								sw->findCaseValue(cmpCI)
									->getCaseSuccessor());
						}
					}
				}
				if (nextSuccs.empty())
					nextSuccs.assign(succ_begin(bb), succ_end(bb));
				for (auto *succ : nextSuccs) {
					if (succ == header) {
						latches.push_back(bb);
					} else if (!L->contains(succ)) {
						ok = false; /* can exit loop on failure */
						break;
					} else if (seen.insert(succ).second) {
						work.push_back(succ);
					}
				}
			}
			if (!ok || latches.empty())
				continue;

			/* Every header PHI must either keep its value on the failure backedge,
			 * receive extractvalue(cx, 0) (which equals cmp on spurious failure), or
			 * be a pure-local backoff counter that cannot affect any loop exit. */
			seen.insert(cx->getParent());
			for (auto &phi : header->phis()) {
				bool phiOk = true;
				for (auto *latch : latches) {
					if (phi.getBasicBlockIndex(latch) < 0) {
						phiOk = false;
						break;
					}
					Value *inc = phi.getIncomingValueForBlock(latch);
					if (inc == &phi || isPreservedOnFailPath(inc, &phi, cx, L, seen))
						continue;
					if (!isPureLocalBackoffPhi(&phi, L)) {
						phiOk = false;
						break;
					}
				}
				if (!phiOk) {
					ok = false;
					break;
				}
			}
			if (ok)
				cx->setWeak(false);
		}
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
				if (PointerMayBeCaptured(ai, /*ReturnCaptures=*/true))
					escaping.push_back(ai);

		for (auto *ai : escaping) {
			IRBuilder<> B(ai);
			Value *size = B.getInt64(DL_.getTypeAllocSize(ai->getAllocatedType()));
			if (ai->isArrayAllocation())
				size = B.CreateMul(
					size, B.CreateZExtOrTrunc(ai->getArraySize(), B.getInt64Ty()));
			auto *mem = B.CreateCall(alloc_, {size, B.getInt64(ai->getAlign().value()),
							  B.getInt32(locIdOf(*ai))});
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

	void rewrite(Instruction &I, SmallPtrSetImpl<const Instruction *> &uninstrumentedStores)
	{
		IRBuilder<> B(&I);

		if (auto *li = dyn_cast<LoadInst>(&I)) {
			if (isLocal(li->getPointerOperand())) {
				++stats_.localAccesses;
				return;
			}
			if (!li->isAtomic()) {
				auto size = DL_.getTypeStoreSize(li->getType()).getFixedValue();
				if (size > 0) {
					B.CreateCall(naLoad_,
						     {li->getPointerOperand(), B.getInt64(size),
						      B.getInt32(locIdOf(I))});
					++stats_.naLoads;
				}
				return;
			}
			auto size = carriedSize(li->getType());
			if (!size)
				return unsupported(I, "atomic load of a value wider than 8 bytes or an aggregate");
			auto *call = B.CreateCall(
				load_, {li->getPointerOperand(),
					B.getInt32(size | ordCode(li->getOrdering()) << 8),
					B.getInt32(locIdOf(I))});
			auto *val = fromI64(B, call, li->getType());
			val->takeName(li);
			li->replaceAllUsesWith(val);
			li->eraseFromParent();
			++stats_.loads;
			return;
		}

		if (auto *si = dyn_cast<StoreInst>(&I)) {
			if (isLocal(si->getPointerOperand())) {
				uninstrumentedStores.insert(si);
				++stats_.localAccesses;
				return;
			}
			if (!si->isAtomic()) {
				auto size = DL_.getTypeStoreSize(si->getValueOperand()->getType())
						    .getFixedValue();
				if (size > 0) {
					B.CreateCall(naStore_,
						     {si->getPointerOperand(), B.getInt64(size),
						      B.getInt32(locIdOf(I))});
					++stats_.naStores;
				}
				return;
			}
			auto size = carriedSize(si->getValueOperand()->getType());
			if (!size)
				return unsupported(I, "atomic store of a value wider than 8 bytes or an aggregate");
			B.CreateCall(store_, {si->getPointerOperand(), toI64(B, si->getValueOperand()),
					      B.getInt32(size | ordCode(si->getOrdering()) << 8),
					      B.getInt32(locIdOf(I))});
			si->eraseFromParent();
			++stats_.stores;
			return;
		}

		if (auto *mt = dyn_cast<MemTransferInst>(&I)) {
			Value *len = B.CreateZExtOrTrunc(mt->getLength(), B.getInt64Ty());
			Value *loc = B.getInt32(locIdOf(I));
			if (!isLocal(mt->getRawSource())) {
				B.CreateCall(naLoad_, {mt->getRawSource(), len, loc});
				++stats_.naLoads;
			}
			if (!isLocal(mt->getRawDest())) {
				B.CreateCall(naStore_, {mt->getRawDest(), len, loc});
				++stats_.naStores;
			} else {
				uninstrumentedStores.insert(mt);
			}
			return;
		}

		if (auto *ms = dyn_cast<MemSetInst>(&I)) {
			if (!isLocal(ms->getRawDest())) {
				Value *len = B.CreateZExtOrTrunc(ms->getLength(), B.getInt64Ty());
				B.CreateCall(naStore_,
					     {ms->getRawDest(), len, B.getInt32(locIdOf(I))});
				++stats_.naStores;
			} else {
				uninstrumentedStores.insert(ms);
			}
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
				 B.getInt32(size | ordCode(rmw->getOrdering()) << 8 | unsigned(op) << 16),
				 B.getInt32(locIdOf(I))});
			auto *val = fromI64(B, call, rmw->getType());
			val->takeName(rmw);
			rmw->replaceAllUsesWith(val);
			rmw->eraseFromParent();
			++stats_.rmws;
			return;
		}

		if (auto *fi = dyn_cast<FenceInst>(&I)) {
			/* Single-thread fences are compiler barriers only */
			if (fi->getSyncScopeID() == SyncScope::SingleThread)
				return;
			B.CreateCall(fence_, {B.getInt32(ordCode(fi->getOrdering())),
					      B.getInt32(locIdOf(I))});
			fi->eraseFromParent();
			++stats_.fences;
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
					  unsigned(cx->isWeak()) << 24),
			       B.getInt32(locIdOf(I))});
		auto *old = fromI64(B, B.CreateExtractValue(call, 0), valTy);
		auto *ok = B.CreateICmpNE(B.CreateExtractValue(call, 1), B.getInt64(0));
		Value *agg = B.CreateInsertValue(PoisonValue::get(cx->getType()), old, 0);
		agg = B.CreateInsertValue(agg, ok, 1);
		agg->takeName(cx);
		cx->replaceAllUsesWith(agg);
		cx->eraseFromParent();
		++stats_.cmpxchgs;
	}

	/*
	 * GenMC's dynamic spin-assume (DSA: __VERIFIER_spin_start without a static
	 * __VERIFIER_assume_internal or ZNE marker) relies on GenMC observing every store in
	 * the loop (including local alloca counter/iterator updates). Because we leave
	 * thread-local stores uninstrumented (and in -dpor-skip-na mode skip all NA stores),
	 * DSA would falsely kill finite loops whose iterator lives in local memory (such as
	 * Rust's `for h in hs { h.join(); }`). Remove DSA markers from any loop that has
	 * uninstrumented stores or opaque calls; static spin-assumes and ZNE loops stay.
	 */
	void stripUnsoundDSA(Function &F, const SmallPtrSetImpl<const Instruction *> &uninstrumentedStores)
	{
		auto *spinStartFn = M_.getFunction("__VERIFIER_spin_start");
		if (!spinStartFn || spinStartFn->use_empty())
			return;
		bool hasSpinStart = false;
		for (auto &I : instructions(F))
			if (auto *ci = dyn_cast<CallInst>(&I);
			    ci && ci->getCalledFunction() == spinStartFn) {
				hasSpinStart = true;
				break;
			}
		if (!hasSpinStart)
			return;

		auto isSafeHook = [](const CallBase *cb) {
			if (auto *ii = dyn_cast<IntrinsicInst>(cb))
				return ii->isLifetimeStartOrEnd() || ii->isAssumeLikeIntrinsic() ||
				       isa<DbgInfoIntrinsic>(ii) || ii->doesNotAccessMemory();
			if (cb->isInlineAsm()) {
				if (auto *ia = dyn_cast<InlineAsm>(cb->getCalledOperand())) {
					auto s = StringRef(ia->getAsmString()).trim();
					if (s.empty() || s == "pause" || s == "rep; nop" ||
					    s == "nop")
						return true;
				}
				return !cb->mayWriteToMemory();
			}
			auto *callee = cb->getCalledFunction();
			if (!callee)
				return false;
			auto n = callee->getName();
			return n == "__dpor_load" || n == "__dpor_store" || n == "__dpor_na_load" ||
			       n == "__dpor_na_store" || n == "__dpor_rmw" || n == "__dpor_cas" ||
			       n == "__dpor_fence" || n == "__dpor_alloc" ||
			       n == "__dpor_set_loc" ||
			       n == "__VERIFIER_loop_begin" || n == "__VERIFIER_spin_start" ||
			       n == "__VERIFIER_assume_internal" ||
			       n == "__VERIFIER_faiZNE_spin_end" ||
			       n == "__VERIFIER_lockZNE_spin_end" ||
			       n == "__VERIFIER_kill_thread" || n == "__VERIFIER_mutex_lock" ||
			       n == "__VERIFIER_mutex_trylock" || n == "__VERIFIER_mutex_unlock" ||
			       n == "__VERIFIER_mutex_lock_u8" ||
			       n == "__VERIFIER_mutex_trylock_u8" ||
			       n == "__VERIFIER_mutex_unlock_u8" ||
			       n == "__dpor_internal" || n == "__dpor_user_enter" ||
			       n == "__dpor_user_leave" || n == "__dpor_noop_thread" ||
			       n == "__dpor_start_tracking";
		};

		auto *loopBeginFn = M_.getFunction("__VERIFIER_loop_begin");
		DominatorTree DT(F);
		LoopInfo LI(DT);
		SmallVector<Instruction *, 8> toErase;
		for (auto *L : LI.getLoopsInPreorder()) {
			auto *header = L->getHeader();
			/* Tag static spin-assumes on loops with header PHIs (pre-loaded PHI loops
			 * like `x = load(p); while (x == 0) { x = load(p); }`) so liveness checks
			 * verify that the reloaded value matches the pre-loop value tested on iter 1. */
			if (!header->phis().empty()) {
				for (auto *bb : L->blocks()) {
					if (LI.getLoopFor(bb) != L)
						continue;
					for (auto &I : *bb) {
						auto *ci = dyn_cast<CallInst>(&I);
						if (!ci || !ci->getCalledFunction() ||
						    ci->getCalledFunction()->getName() !=
							    "__VERIFIER_assume_internal" ||
						    ci->arg_size() < 2)
							continue;
						if (auto *c = dyn_cast<ConstantInt>(
							    ci->getArgOperand(1));
						    c && c->getZExtValue() == 2 /* AssumeType::Spinloop */)
							ci->setArgOperand(
								1, ConstantInt::get(c->getType(), 3));
					}
				}
			}
			SmallVector<CallInst *, 2> starts;
			for (auto &I : *header)
				if (auto *ci = dyn_cast<CallInst>(&I);
				    ci && ci->getCalledFunction() == spinStartFn)
					starts.push_back(ci);
			if (starts.empty())
				continue;

			bool hasStaticOrZNE = false;
			bool hasInvisibleEffect = false;
			bool hasMutatingHeaderPhi = false;
			for (auto &phi : header->phis()) {
				for (unsigned i = 0; i < phi.getNumIncomingValues(); ++i) {
					if (L->contains(phi.getIncomingBlock(i)) &&
					    phi.getIncomingValue(i) != &phi) {
						hasMutatingHeaderPhi = true;
						break;
					}
				}
				if (hasMutatingHeaderPhi)
					break;
			}
			for (auto *bb : L->blocks()) {
				for (auto &I : *bb) {
					if (uninstrumentedStores.contains(&I))
						hasInvisibleEffect = true;
					if (auto *cb = dyn_cast<CallBase>(&I)) {
						if (auto *callee = cb->getCalledFunction()) {
							auto n = callee->getName();
							if (LI.getLoopFor(bb) == L &&
							    (n == "__VERIFIER_assume_internal" ||
							     n == "__VERIFIER_faiZNE_spin_end" ||
							     n == "__VERIFIER_lockZNE_spin_end"))
								hasStaticOrZNE = true;
						}
						if (!isSafeHook(cb))
							hasInvisibleEffect = true;
					}
				}
			}
			if (!hasStaticOrZNE && (hasInvisibleEffect || hasMutatingHeaderPhi)) {
				for (auto *s : starts)
					toErase.push_back(s);
				if (loopBeginFn) {
					if (auto *pre = L->getLoopPreheader()) {
						for (auto it = pre->rbegin(); it != pre->rend(); ++it) {
							if (auto *ci = dyn_cast<CallInst>(&*it);
							    ci && ci->getCalledFunction() == loopBeginFn) {
								toErase.push_back(ci);
								break;
							}
						}
					}
				}
			}
		}
		for (auto *I : toErase)
			I->eraseFromParent();
	}

	Module &M_;
	const DataLayout &DL_;
	DporStats &stats_;
	LLVMContext &ctx_;
	SmallPtrSet<const GlobalVariable *, 16> escapingTLS_;
	StructType *casRetTy_ = nullptr;
	FunctionCallee load_, store_, naLoad_, naStore_, rmw_, cas_, fence_, alloc_, setLoc_;
	using LocKey = std::tuple<std::string, std::string, uint32_t>;
	std::map<LocKey, uint32_t> locMap_;
	SmallVector<LocKey, 64> locs_;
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
	bool ignore = false;
	bool shouldPanic = false;
	std::string shouldPanicMsg;
};

/* Read byte `offset` from a ConstantStruct composed of byte arrays / zeroinitializers / ptrs. */
auto readConstStructByte(const DataLayout &DL, const ConstantStruct *st, uint64_t offset,
			 uint8_t &out) -> bool
{
	const auto *layout = DL.getStructLayout(st->getType());
	if (offset >= layout->getSizeInBytes())
		return false;
	unsigned idx = layout->getElementContainingOffset(offset);
	uint64_t rel = offset - layout->getElementOffset(idx);
	const Constant *elem = st->getOperand(idx);
	if (isa<ConstantAggregateZero>(elem)) {
		out = 0;
		return true;
	}
	if (const auto *cda = dyn_cast<ConstantDataArray>(elem)) {
		if (cda->getElementType()->isIntegerTy(8) && rel < cda->getNumElements()) {
			out = static_cast<uint8_t>(cda->getElementAsInteger(rel));
			return true;
		}
	}
	return false;
}

/* Read a little-endian uint64 at byte `offset` from a ConstantStruct. */
auto readConstStructU64(const DataLayout &DL, const ConstantStruct *st, uint64_t offset,
			uint64_t &out) -> bool
{
	uint64_t v = 0;
	for (uint64_t b = 0; b < 8; ++b) {
		uint8_t byte = 0;
		if (!readConstStructByte(DL, st, offset + b, byte))
			return false;
		v |= static_cast<uint64_t>(byte) << (8 * b);
	}
	out = v;
	return true;
}

/*
 * libtest describes each #[test] with a constant TestDescAndFn: among its fields are a
 * pointer to the test's name (followed by its length), `should_panic` (offset 0),
 * `ignore` (offset 120), and a pointer to a function that runs the test and writes its
 * Result<(), String> through an sret pointer.
 */
auto discoverRustTests(Module &M) -> std::vector<RustTest>
{
	const DataLayout &DL = M.getDataLayout();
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
		RustTest rt{raw.substr(0, nameLen).str(), nameVar, fn, false, false, ""};
		const auto *layout = DL.getStructLayout(st->getType());
		if (layout->getSizeInBytes() >= 124) {
			uint8_t spTag = 0, ignByte = 0;
			if (readConstStructByte(DL, st, 0, spTag) && (spTag == 1 || spTag == 2)) {
				rt.shouldPanic = true;
				if (spTag == 2 && st->getNumOperands() > 1) {
					unsigned ptrIdx = layout->getElementContainingOffset(8);
					uint64_t msgLen = 0;
					if (auto *mgv = dyn_cast<GlobalVariable>(
						    st->getOperand(ptrIdx)->stripPointerCasts());
					    mgv && mgv->hasInitializer() &&
					    readConstStructU64(DL, st, 16, msgLen)) {
						if (auto *mbytes = dyn_cast<ConstantDataArray>(
							    mgv->getInitializer());
						    mbytes &&
						    mbytes->getElementType()->isIntegerTy(8) &&
						    msgLen <= mbytes->getNumElements())
							rt.shouldPanicMsg =
								mbytes->getRawDataValues()
									.substr(0, msgLen)
									.str();
					}
				}
			}
			if (readConstStructByte(DL, st, 120, ignByte) && ignByte == 1)
				rt.ignore = true;
		}
		tests.push_back(std::move(rt));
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

	auto *entryTy = StructType::get(ctx, {ptr, i64, ptr, i64});
	std::vector<Constant *> rows;
	for (const auto &t : tests) {
		uint64_t flags = (t.shouldPanic ? 1ULL : 0ULL) | (t.ignore ? 2ULL : 0ULL);
		rows.push_back(ConstantStruct::get(
			entryTy, {t.nameData, ConstantInt::get(i64, t.name.size()), t.fn,
				  ConstantInt::get(i64, flags)}));
	}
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
					    "clock_nanosleep", "gettid",      "mmap",
					    "mmap64"};
	for (const auto *name : names)
		if (auto *F = M.getFunction(name); F && F->isDeclaration())
			F->setName(std::string("__dpor_") + name);
	if (auto *F = M.getFunction("pthread_exit"); F && F->isDeclaration())
		F->setName("__VERIFIER_thread_exit");

	/* Mark non-capturing pointer arguments on known libc/runtime declarations so
	 * PostOrderFunctionAttrsPass can infer captures(none) on callers (std::thread::sleep,
	 * Instant::now, Mutex::lock, etc.) without moving thread-local temporaries to arena. */
	auto noCap = Attribute::getWithCaptureInfo(M.getContext(), CaptureInfo::none());
	auto markAllPtrArgsNoCap = [&](StringRef fnName) {
		if (auto *F = M.getFunction(fnName); F && F->isDeclaration())
			for (unsigned i = 0; i < F->arg_size(); ++i)
				if (F->getArg(i)->getType()->isPointerTy())
					F->addParamAttr(i, noCap);
	};
	for (StringRef fn : {"__dpor_clock_gettime", "__dpor_nanosleep", "__dpor_clock_nanosleep",
			     "__dpor_pthread_join", "__dpor_futex_mutex_lock", "__dpor_free",
			     "__VERIFIER_mutex_init", "__VERIFIER_mutex_lock",
			     "__VERIFIER_mutex_trylock", "__VERIFIER_mutex_unlock",
			     "__VERIFIER_mutex_destroy", "write", "read", "strlen", "memcmp",
			     "bcmp", "memchr", "abort", "__assert_fail"})
		markAllPtrArgsNoCap(fn);
	if (auto *F = M.getFunction("__dpor_pthread_create"); F && F->isDeclaration()) {
		if (F->arg_size() >= 1 && F->getArg(0)->getType()->isPointerTy())
			F->addParamAttr(0, noCap); /* pthread_t *thread */
		if (F->arg_size() >= 2 && F->getArg(1)->getType()->isPointerTy())
			F->addParamAttr(1, noCap); /* const pthread_attr_t *attr */
		/* arg 3 (void *arg) genuinely escapes to the child thread! */
	}
	if (auto *F = M.getFunction("__dpor_posix_memalign"); F && F->isDeclaration())
		if (F->arg_size() >= 1 && F->getArg(0)->getType()->isPointerTy())
			F->addParamAttr(0, noCap);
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
	auto isYieldFn = [&](const Function *F) {
		if (!F)
			return false;
		if (yield && yield->isDeclaration() && F == yield)
			return true;
		auto dem = llvm::demangle(F->getName().str());
		return dem == "std::thread::functions::yield_now" ||
		       dem == "std::thread::yield_now";
	};
	for (auto &F : M)
		for (auto &I : instructions(F)) {
			auto *cb = dyn_cast<CallBase>(&I);
			if (!cb || isa<InvokeInst>(cb))
				continue;
			if (cb->getIntrinsicID() == Intrinsic::x86_sse2_pause ||
			    isYieldFn(cb->getCalledFunction()))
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
 * Only loops that issue explored events are bounded - atomic accesses, indirect calls
 * (closures / dyn Trait / Future::poll), or calls that may reach one or a lock, thread
 * or futex operation. Any other loop is ordinary computation the explorer does not see.
 */
auto issuesEvent(const Instruction &I, const SmallPtrSetImpl<const Function *> &eventFuns) -> bool
{
	if (const auto *li = dyn_cast<LoadInst>(&I))
		return li->isAtomic();
	if (const auto *si = dyn_cast<StoreInst>(&I))
		return si->isAtomic();
	if (isa<AtomicRMWInst>(I) || isa<AtomicCmpXchgInst>(I) || isa<FenceInst>(I))
		return true;
	if (const auto *cb = dyn_cast<CallBase>(&I)) {
		if (const auto *callee = cb->getCalledFunction())
			return eventFuns.contains(callee);
		return !cb->isInlineAsm();
	}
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
		     name == "__dpor_futex_mutex_lock" || name == "__dpor_load" ||
		     name == "__dpor_store" || name == "__dpor_rmw" || name == "__dpor_cas" ||
		     name == "__dpor_fence"))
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
		const bool isTryLock = (StringRef(dem).starts_with("<std::sync::poison::mutex::Mutex<") ||
					StringRef(dem).starts_with("<std::sync::nonpoison::mutex::Mutex<") ||
					StringRef(dem).starts_with("<std::sync::mutex::Mutex<")) &&
				       StringRef(dem).ends_with(">::try_lock");

		if (contended.empty() && wakes.empty() && !isTryLock)
			continue;

		DominatorTree DT(F);
		auto hasIntervening = [&](Instruction *dom, Instruction *target,
					  const SmallVectorImpl<Instruction *> &barriers) {
			for (auto *b : barriers)
				if (samePtr(b->getOperand(0), target->getOperand(0)) &&
				    DT.dominates(dom, b) && DT.dominates(b, target))
					return true;
			return false;
		};
		auto findClosestDom = [&](CallInst *target,
					  const SmallVectorImpl<Instruction *> &cands,
					  const SmallPtrSetImpl<Instruction *> &claimed,
					  const SmallVectorImpl<Instruction *> &barriers)
			-> Instruction * {
			Instruction *best = nullptr;
			for (auto *c : cands) {
				if (claimed.contains(c) ||
				    !samePtr(c->getOperand(0), target->getArgOperand(0)))
					continue;
				if (!DT.dominates(c, target))
					continue;
				if (hasIntervening(c, target, barriers))
					continue;
				if (!best || DT.dominates(best, c))
					best = c;
			}
			return best;
		};

		/* Snapshot original lists as barriers before erasing matched instructions */
		SmallVector<Instruction *, 4> allCases = cases, allSwaps = swaps;
		SmallPtrSet<Instruction *, 4> claimedCases, claimedSwaps;

		/* Operand 0 is the address for the helper calls and for both instructions */
		for (auto *slow : contended) {
			Instruction *cas = findClosestDom(slow, allCases, claimedCases, allSwaps);
			auto *retTy = cas ? dyn_cast<StructType>(cas->getType()) : nullptr;
			const bool validRet =
				retTy && retTy->getNumElements() == 2 &&
				(!isa<AtomicCmpXchgInst>(cas) ||
				 (retTy->getElementType(0)->isIntegerTy(32) &&
				  retTy->getElementType(1)->isIntegerTy(1)));
			if (!cas || !validRet) {
				++missed;
				missedIn.insert(llvm::demangle(F.getName().str()));
				continue;
			}
			claimedCases.insert(cas);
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
			Instruction *swap = findClosestDom(wake, allSwaps, claimedSwaps, allCases);
			if (!swap || !swap->getType()->isIntegerTy(32)) {
				++missed;
				missedIn.insert(llvm::demangle(F.getName().str()));
				continue;
			}
			claimedSwaps.insert(swap);
			IRBuilder<> B(swap);
			B.CreateCall(unlockFn, {swap->getOperand(0)});
			swap->replaceAllUsesWith(ConstantInt::get(i32, 1)); /* was locked, no waiters */
			swap->eraseFromParent();
			swaps.erase(std::find(swaps.begin(), swaps.end(), swap));
			++unlocks;
		}
		if (isTryLock) {
			bool okTry = false;
			if (cases.size() == 1) {
				auto *cas = cases[0];
				auto *retTy = dyn_cast<StructType>(cas->getType());
				if (retTy && retTy->getNumElements() == 2 &&
				    retTy->getElementType(0)->isIntegerTy() &&
				    retTy->getElementType(1)->isIntegerTy()) {
					IRBuilder<> B(cas);
					auto *r = B.CreateCall(trylockFn, {cas->getOperand(0)});
					/* helper: { 0 = Ok / 1 = Err, value };
					 * instruction: { old, success } */
					Value *first = B.CreateZExtOrTrunc(
						r, retTy->getElementType(0));
					Value *second =
						isa<AtomicCmpXchgInst>(cas)
							? B.CreateZExtOrTrunc(
								  B.CreateICmpEQ(
									  r,
									  ConstantInt::get(i32, 0)),
								  retTy->getElementType(1))
							: B.CreateZExtOrTrunc(
								  r, retTy->getElementType(1));
					Value *res = B.CreateInsertValue(
						PoisonValue::get(retTy), first, 0);
					res = B.CreateInsertValue(res, second, 1);
					cas->replaceAllUsesWith(res);
					cas->eraseFromParent();
					++trylocks;
					okTry = true;
				}
			}
			if (!okTry) {
				++missed;
				missedIn.insert(llvm::demangle(F.getName().str()));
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
						"rustc_std_workspace_alloc", "proc_macro",
						"__rustc", "___rustc"};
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

/* Strip LLVM duplicate suffix ` (.NNN)` and legacy Rust hash `::h0123456789abcdef`. */
auto stripSymbolSuffix(StringRef dem) -> StringRef
{
	if (dem.ends_with(")")) {
		size_t lp = dem.rfind(" (.");
		if (lp != StringRef::npos) {
			StringRef digits = dem.slice(lp + 3, dem.size() - 1);
			bool allDig = !digits.empty();
			for (char c : digits)
				allDig &= std::isdigit(static_cast<unsigned char>(c)) != 0;
			if (allDig)
				dem = dem.substr(0, lp);
		}
	}
	if (dem.size() > 19) {
		size_t pos = dem.size() - 19;
		if (dem.substr(pos, 3) == "::h") {
			bool allHex = true;
			for (char c : dem.substr(pos + 3))
				allHex &= std::isxdigit(static_cast<unsigned char>(c)) != 0;
			if (allHex)
				return dem.substr(0, pos);
		}
	}
	return dem;
}

void replaceWithTrivialReturn(Function &F, Constant *retVal = nullptr)
{
	F.deleteBody();
	F.setPersonalityFn(nullptr);
	F.removeFnAttr(Attribute::NoReturn);
	F.removeFnAttr(Attribute::AlwaysInline);
	for (auto *u : F.users())
		if (auto *cb = dyn_cast<CallBase>(u))
			cb->removeFnAttr(Attribute::NoReturn);
	auto *bb = BasicBlock::Create(F.getContext(), "entry", &F);
	IRBuilder<> B(bb);
	if (F.getReturnType()->isVoidTy())
		B.CreateRetVoid();
	else
		B.CreateRet(retVal ? retVal : Constant::getNullValue(F.getReturnType()));
}

/* No-op Rust's Unix SIGALTSTACK thread-exit bookkeeping (global LOCK + SPIN_LOCK on every
 * thread start/exit); DetHV already places PROT_NONE guard pages on every fiber stack. */
void noopStackOverflow(Module &M)
{
	for (auto &F : M) {
		if (F.isDeclaration() || F.hasStructRetAttr())
			continue;
		auto dem = llvm::demangle(F.getName().str());
		auto base = stripSymbolSuffix(dem);
		if (base == "std::sys::pal::unix::stack_overflow::handler_signal::make_handler" ||
		    base == "std::sys::pal::unix::stack_overflow::imp::make_handler" ||
		    base == "std::sys::pal::unix::stack_overflow::thread_info::set_current_info" ||
		    base == "std::sys::pal::unix::stack_overflow::thread_info::delete_current_info" ||
		    base == "<std::sys::pal::unix::stack_overflow::Handler as core::ops::drop::Drop>::drop" ||
		    base == "core::ptr::drop_glue::<std::sys::pal::unix::stack_overflow::Handler>")
			replaceWithTrivialReturn(F);
	}
}

/* Collapse spin-before-park loops in parking_lot_core::SpinWait and crossbeam_utils::Backoff
 * so contended threads proceed directly to parking instead of spinning for 10-12 iterations. */
void collapseSpinWaits(Module &M)
{
	auto &ctx = M.getContext();
	for (auto &F : M) {
		if (F.isDeclaration() || F.hasStructRetAttr())
			continue;
		auto dem = llvm::demangle(F.getName().str());
		auto base = stripSymbolSuffix(dem);
		if (base == "<parking_lot_core::spinwait::SpinWait>::spin" &&
		    F.getReturnType()->isIntegerTy(1)) {
			replaceWithTrivialReturn(F, ConstantInt::getFalse(ctx));
			F.addFnAttr(Attribute::AlwaysInline);
		} else if ((base == "<parking_lot_core::spinwait::SpinWait>::spin_no_yield" ||
			    base == "<crossbeam_utils::backoff::Backoff>::spin" ||
			    base == "<crossbeam_utils::backoff::Backoff>::snooze") &&
			   F.getReturnType()->isVoidTy()) {
			replaceWithTrivialReturn(F);
			F.addFnAttr(Attribute::AlwaysInline);
		} else if (base == "<crossbeam_utils::backoff::Backoff>::is_completed" &&
			   F.getReturnType()->isIntegerTy(1)) {
			replaceWithTrivialReturn(F, ConstantInt::getTrue(ctx));
			F.addFnAttr(Attribute::AlwaysInline);
		}
	}
}

/* Lower parking_lot::RawMutex (1-byte AtomicU8) to GenMC mutex ops when parking_lot::Condvar
 * requeue (mark_parked / mark_parked_if_locked) is not reachable in the module. */
void lowerParkingLotMutexes(Module &M)
{
	for (auto &F : M) {
		if (F.isDeclaration() || F.use_empty())
			continue;
		auto dem = llvm::demangle(F.getName().str());
		auto base = stripSymbolSuffix(dem);
		if (base == "<parking_lot::raw_mutex::RawMutex>::mark_parked" ||
		    base == "<parking_lot::raw_mutex::RawMutex>::mark_parked_if_locked")
			return; /* Condvar requeue touches RawMutex state directly; keep unlowered */
	}

	auto &ctx = M.getContext();
	auto *i32 = Type::getInt32Ty(ctx);
	auto *i8 = Type::getInt8Ty(ctx);
	auto *ptr = PointerType::getUnqual(ctx);
	auto noCap = Attribute::getWithCaptureInfo(ctx, CaptureInfo::none());
	auto getFn = [&](StringRef name) {
		auto fc = M.getOrInsertFunction(name, FunctionType::get(i32, {ptr}, false));
		if (auto *fn = dyn_cast<Function>(fc.getCallee()))
			fn->addParamAttr(0, noCap);
		return fc;
	};
	auto lockFn = getFn("__VERIFIER_mutex_lock_u8");
	auto trylockFn = getFn("__VERIFIER_mutex_trylock_u8");
	auto unlockFn = getFn("__VERIFIER_mutex_unlock_u8");

	unsigned lowered = 0;
	for (auto &F : M) {
		if (F.isDeclaration() || F.arg_size() != 1 || !F.getArg(0)->getType()->isPointerTy())
			continue;
		auto dem = llvm::demangle(F.getName().str());
		auto base = stripSymbolSuffix(dem);
		bool isLock = (base == "<parking_lot::raw_mutex::RawMutex as lock_api::mutex::RawMutex>::lock") &&
			      F.getReturnType()->isVoidTy();
		bool isTryLock = (base == "<parking_lot::raw_mutex::RawMutex as lock_api::mutex::RawMutex>::try_lock") &&
				 F.getReturnType()->isIntegerTy(1);
		bool isUnlock = (base == "<parking_lot::raw_mutex::RawMutex as lock_api::mutex::RawMutex>::unlock" ||
				 base == "<parking_lot::raw_mutex::RawMutex as lock_api::mutex::RawMutexFair>::unlock_fair") &&
				F.getReturnType()->isVoidTy();
		bool isLocked = (base == "<parking_lot::raw_mutex::RawMutex as lock_api::mutex::RawMutex>::is_locked") &&
				F.getReturnType()->isIntegerTy(1);
		bool isBump = (base == "<parking_lot::raw_mutex::RawMutex as lock_api::mutex::RawMutexFair>::bump") &&
			      F.getReturnType()->isVoidTy();
		if (!isLock && !isTryLock && !isUnlock && !isLocked && !isBump)
			continue;

		F.deleteBody();
		F.setPersonalityFn(nullptr);
		F.removeFnAttr(Attribute::NoReturn);
		auto *bb = BasicBlock::Create(ctx, "entry", &F);
		IRBuilder<> B(bb);
		Value *self = F.getArg(0);
		if (isLock) {
			B.CreateCall(lockFn, {self});
			B.CreateRetVoid();
		} else if (isTryLock) {
			auto *r = B.CreateCall(trylockFn, {self});
			B.CreateRet(B.CreateICmpEQ(r, ConstantInt::get(i32, 0)));
		} else if (isUnlock) {
			B.CreateCall(unlockFn, {self});
			B.CreateRetVoid();
		} else if (isLocked) {
			auto *li = B.CreateLoad(i8, self);
			li->setAtomic(AtomicOrdering::Acquire);
			li->setAlignment(Align(1));
			B.CreateRet(B.CreateICmpNE(li, ConstantInt::get(i8, 0)));
		} else { /* bump */
			B.CreateCall(unlockFn, {self});
			B.CreateCall(lockFn, {self});
			B.CreateRetVoid();
		}
		++lowered;
	}
	if (lowered)
		errs() << "DporPass: lowered " << lowered << " parking_lot::RawMutex method(s)\n";
}

/* Defer snapshot & tracking until entering the function named by -dpor-track-from. */
void applyTrackFrom(Module &M)
{
	if (trackFrom.empty())
		return;
	auto &ctx = M.getContext();
	auto *i32 = Type::getInt32Ty(ctx);
	new GlobalVariable(M, i32, true, GlobalValue::ExternalLinkage, ConstantInt::get(i32, 1),
			   "__dpor_deferred_start");
	auto startFn = M.getOrInsertFunction("__dpor_start_tracking",
					     FunctionType::get(Type::getVoidTy(ctx), false));

	SmallVector<Function *, 4> exact, substr;
	for (auto &F : M) {
		if (F.isDeclaration() || F.getName().starts_with("__dpor_") || F.getName() == "main")
			continue;
		auto dem = llvm::demangle(F.getName().str());
		auto base = stripSymbolSuffix(dem);
		if (base == trackFrom || dem == trackFrom || F.getName() == trackFrom ||
		    base.ends_with("::" + trackFrom))
			exact.push_back(&F);
		else if (base.contains(trackFrom) || F.getName().contains(trackFrom))
			substr.push_back(&F);
	}
	auto &targets = !exact.empty() ? exact : substr;
	if (targets.empty())
		report_fatal_error(Twine("DporPass: -dpor-track-from=") + trackFrom +
				   " did not match any function in the module");
	for (auto *F : targets) {
		IRBuilder<> B(&*F->getEntryBlock().getFirstInsertionPt());
		B.CreateCall(startFn);
		errs() << "DporPass: --track-from armed on "
		       << stripSymbolSuffix(llvm::demangle(F->getName().str())) << "\n";
	}
}

/* Replace matching function definitions with a trivial return before GlobalDCE. */
void applyNoopFuns(Module &M)
{
	if (noopFuns.empty())
		return;
	unsigned count = 0;
	for (auto &F : M) {
		if (F.isDeclaration() || F.getName().starts_with("__dpor_") || F.getName() == "main")
			continue;
		auto dem = llvm::demangle(F.getName().str());
		auto base = stripSymbolSuffix(dem);
		bool match = false;
		for (const auto &pat : noopFuns) {
			if (dem == pat || base == pat || F.getName() == pat) {
				match = true;
				break;
			}
		}
		if (!match)
			continue;
		if (F.hasStructRetAttr()) {
			errs() << "DporPass: warning: skipping --noop-funs on sret function "
			       << base << "\n";
			continue;
		}
		replaceWithTrivialReturn(F);
		++count;
	}
	errs() << "DporPass: replaced " << count << " function(s) with no-op bodies\n";
}

/* Wrap functions matching --noop-threads=<substr> with __dpor_noop_thread(+1/-1) so any
 * pthread_create invoked while they are on the call stack returns a dummy sentinel TID. */
void markNoopThreads(Module &M)
{
	if (noopThreads.empty())
		return;
	auto &ctx = M.getContext();
	auto *i32 = Type::getInt32Ty(ctx);
	auto *voidTy = Type::getVoidTy(ctx);
	auto hook = M.getOrInsertFunction("__dpor_noop_thread",
					  FunctionType::get(voidTy, {i32}, false));
	unsigned count = 0;
	for (auto &F : M) {
		if (F.isDeclaration() || F.getName().starts_with("__dpor_") || F.getName() == "main" ||
		    F.hasFnAttribute(Attribute::Naked))
			continue;
		auto dem = llvm::demangle(F.getName().str());
		bool match = false;
		for (const auto &sub : noopThreads) {
			if (dem.find(sub) != std::string::npos ||
			    F.getName().contains(sub)) {
				match = true;
				break;
			}
		}
		if (!match)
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
		B.CreateCall(hook, {B.getInt32(1)});
		for (auto *r : rets) {
			IRBuilder<> RB(r);
			RB.CreateCall(hook, {RB.getInt32(-1)});
		}
		++count;
	}
	errs() << "DporPass: marked " << count << " function(s) for --noop-threads suppression\n";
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
				for (const auto &t : tests) {
					out << t.name;
					if (t.ignore || t.shouldPanic) {
						out << "\t"
						    << (t.ignore ? "ignore" : "")
						    << (t.ignore && t.shouldPanic ? "," : "")
						    << (t.shouldPanic ? "should_panic" : "");
						if (t.shouldPanic && !t.shouldPanicMsg.empty()) {
							out << "\t";
							for (char ch : t.shouldPanicMsg)
								out << (ch == '\n' || ch == '\r' ||
										ch == '\t'
									? ' '
									: ch);
						}
					}
					out << "\n";
				}
			}
			entry = buildRustEntry(M, tests);
			noopStackOverflow(M);
			applyNoopFuns(M);
		} else {
			applyNoopFuns(M);
		}
		if (!prepareForNativeLink(M, entry))
			report_fatal_error("DporPass: the module does not define main()");
		if (rustMode) {
			GlobalDCEPass().run(M, AM);
			dropSchedulingHints(M);
			collapseSpinWaits(M);
			redirectRustLibcCalls(M);
			lowerRustMutexes(M);
			lowerParkingLotMutexes(M);
			replaceRustMutexSlowPath(M);
			inlineRustAtomicHelpers(M, AM);
			GlobalDCEPass().run(M, AM);
			applyTrackFrom(M);
			markNoopThreads(M);
			if (skipStdInternals)
				markRustRegions(M);
		} else {
			applyTrackFrom(M);
		}
	}
	if (!instrument)
		return PreservedAnalyses::none();

	Instrumenter instr(M, stats);
	for (auto &F : M) {
		if (F.isDeclaration() || F.hasFnAttribute(Attribute::Naked) ||
		    (F.getName().starts_with("__dpor_") && F.getName() != "__dpor_main"))
			continue;
		instr.run(F);
	}
	instr.emitLocTable();
	/* Bound loops AFTER strengthenWeakCASRetryLoops / stripUnsoundDSA so the injected
	 * dpor.bound counter PHI never interferes with weak-CAS or spin-assume analysis. */
	if (rustMode && unroll_ >= 0)
		boundRustLoops(M, static_cast<unsigned>(unroll_));
	/* Clear inferred memory/nosync attributes on defined functions: after instrumentation
	 * replaces atomic loads with __dpor_load() calls, stale memory(read) / nosync attrs
	 * would let backend codegen (-O1) illegally CSE or hoist instrumented calls. */
	for (auto &F : M) {
		if (F.isDeclaration())
			continue;
		F.removeFnAttr(Attribute::Memory);
		F.removeFnAttr(Attribute::NoSync);
		F.removeFnAttr(Attribute::Speculatable);
	}
	if (rustMode) {
		auto *i32 = Type::getInt32Ty(M.getContext());
		new GlobalVariable(M, i32, true, GlobalValue::ExternalLinkage,
				   ConstantInt::get(i32, 1), "__dpor_no_uninit_mode");
		if (skipNa)
			new GlobalVariable(M, i32, true, GlobalValue::ExternalLinkage,
					   ConstantInt::get(i32, 1), "__dpor_no_na_mode");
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
