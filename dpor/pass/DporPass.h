/*
 * DporPass: turns every memory access another thread could observe into a call into the
 * DPOR runtime, so that the hypervisor (and through it GenMC) decides what each access
 * reads and in which order the threads run.
 *
 * Unlike a race detector's instrumentation, plain (non-atomic) accesses are reported the
 * same way as atomic ones: every one of them is a scheduling point to be explored.
 *
 * Meant to run after GenMC's own IR pipeline (inlining, SROA/mem2reg, spin-loop to assume),
 * which already removes the accesses that can only ever be thread-local.
 */
#ifndef DPOR_PASS_H
#define DPOR_PASS_H

#include <llvm/IR/PassManager.h>

#include <string>
#include <vector>

struct DporStats {
	unsigned loads = 0, stores = 0, rmws = 0, cmpxchgs = 0; /* rewritten into hooks */
	unsigned localAccesses = 0;   /* left alone: non-escaping stack slot, TLS, constant */
	unsigned movedAllocas = 0;    /* address-taken locals moved to the explored arena */
	std::vector<std::string> unsupported; /* accesses left native although they may be shared */
};

class DporPass : public llvm::PassInfoMixin<DporPass> {
public:
	explicit DporPass(DporStats *stats = nullptr) : stats_(stats) {}

	auto run(llvm::Module &M, llvm::ModuleAnalysisManager &AM) -> llvm::PreservedAnalyses;

	static auto isRequired() -> bool { return true; }

private:
	DporStats *stats_;
};

#endif /* DPOR_PASS_H */
