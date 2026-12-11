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
	unsigned loads = 0, stores = 0, naLoads = 0, naStores = 0, rmws = 0, cmpxchgs = 0,
		 fences = 0; /* rewritten into hooks */
	unsigned localAccesses = 0;   /* left alone: non-escaping stack slot, TLS, constant */
	unsigned movedAllocas = 0;    /* address-taken locals moved to the explored arena */
	std::vector<std::string> unsupported; /* accesses left native although they may be shared */
};

/* True when the module is a Rust test crate (-dpor-rust) */
auto dporRustMode() -> bool;

class DporPass : public llvm::PassInfoMixin<DporPass> {
public:
	/*
	 * A Rust crate is handled in two stages, so that loops can be analysed in between
	 * on optimised IR (GenMC's spin-loop pass):
	 *   Prepare     test entry points, libc and Mutex rewriting
	 *   Instrument  the loop bound, then the hooks
	 * `unroll` >= 0 bounds every loop that issues explored events to that many
	 * iterations (Rust only; C uses GenMC's own unroll pass).
	 */
	enum class Stage { All, Prepare, Instrument };
	explicit DporPass(DporStats *stats = nullptr, Stage stage = Stage::All, int unroll = -1)
		: stats_(stats), stage_(stage), unroll_(unroll)
	{}

	auto run(llvm::Module &M, llvm::ModuleAnalysisManager &AM) -> llvm::PreservedAnalyses;

	static auto isRequired() -> bool { return true; }

private:
	DporStats *stats_;
	Stage stage_;
	int unroll_;
};

#endif /* DPOR_PASS_H */
