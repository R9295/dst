/*
 * dpor-instrument: LLVM IR in, DPOR-instrumented LLVM IR out.
 *
 *   1. GenMC's own transformation pipeline, exactly as its `genmc` tool runs it before
 *      interpreting a program (inlining, SROA/mem2reg, spin loops turned into assumes...).
 *      The instrumented program therefore produces the same events GenMC's interpreter
 *      would, which keeps the explored state space the same.
 *   2. DporPass: the remaining shared memory accesses become calls into the runtime.
 *
 * The input must have been compiled the way GenMC compiles its inputs:
 *   clang -O0 -Xclang -disable-O0-optnone -fno-discard-value-names -g \
 *         -I<genmc>/lli/runtime-include/c -S -emit-llvm
 */
#include "DporPass.h"

#include "passes/LLIConfig.hpp"
#include "passes/LLVMModule.hpp"
#include "passes/ModuleInfo.hpp"
#include "passes/Transforms/CallInfoCollectionPass.hpp"
#include "passes/Transforms/DeclareInternalsPass.hpp"
#include "passes/Transforms/EscapeCheckerPass.hpp"
#include "passes/Transforms/SpinAssumePass.hpp"

#include <llvm/IR/LLVMContext.h>
#include <llvm/IR/Module.h>
#include <llvm/IR/Verifier.h>
#include <llvm/Passes/PassBuilder.h>
#include <llvm/Support/CommandLine.h>
#include <llvm/Support/raw_ostream.h>

#include <cstdlib>
#include <memory>

using namespace llvm;

static cl::OptionCategory cat("dpor-instrument options");
static cl::opt<std::string> inputFile(cl::Positional, cl::Required, cl::desc("<input .ll/.bc>"),
				      cl::cat(cat));
static cl::opt<std::string> outputFile("o", cl::Required, cl::desc("Output .ll file"),
				       cl::value_desc("file"), cl::cat(cat));
static cl::opt<std::string> dumpTransformed(
	"dump-genmc-ir", cl::desc("Also write the IR as it is after GenMC's passes"),
	cl::value_desc("file"), cl::cat(cat));
static cl::opt<bool> noSpinAssume("disable-spin-assume",
				  cl::desc("Do not turn spin loops into assume statements"),
				  cl::cat(cat));
static cl::opt<int> unroll("unroll", cl::init(-1), cl::value_desc("N"),
			   cl::desc("Unroll loops N times (default: no unrolling)"), cl::cat(cat));
static cl::opt<bool> noGenmcPasses(
	"no-genmc-passes",
	cl::desc("Skip GenMC's IR pipeline (for IR not written against GenMC's headers, e.g. Rust)"),
	cl::cat(cat));
static cl::opt<bool> quiet("quiet", cl::desc("Do not print the instrumentation summary"),
			   cl::cat(cat));

auto main(int argc, char **argv) -> int
{
	cl::HideUnrelatedOptions(cat);
	cl::ParseCommandLineOptions(argc, argv, "DPOR instrumentation for DetHV\n");

	auto ctx = std::make_unique<LLVMContext>();
	auto mod = LLVMModule::parseLLVMModule(inputFile, ctx);
	if (!mod) {
		errs() << "dpor-instrument: cannot parse " << inputFile << "\n";
		return 1;
	}

	/* The defaults of the genmc tool, minus the annotation-driven optimisations
	 * (helper/confirmation/final-write) that the runtime does not implement */
	LLIConfig conf;
	conf.inputFile = inputFile;
	conf.castElimination = true;
	conf.inlineFunctions = true;
	conf.loopJumpThreading = true;
	conf.spinAssume = !noSpinAssume;
	conf.codeCondenser = true;
	conf.loadAnnot = true;
	conf.assumePropagation = true;
	conf.mmDetector = false;
	conf.helper = false;
	conf.confirmation = false;
	conf.finalWrite = false;
	conf.liveness = false;
	conf.bam = true;
	if (unroll >= 0)
		conf.unroll = static_cast<unsigned>(unroll);

	DporStats stats;
	if (dporRustMode()) {
		/*
		 * Rust: GenMC's interpreter-oriented pipeline does not apply, but its spin-loop
		 * pass does. Prepare the crate, optimise it with LLVM's standard pipeline so
		 * that loops are in SSA form with their callees inlined, let GenMC turn the
		 * loops it can prove free of side effects into assumes, then bound the rest
		 * (--unroll) and insert the hooks.
		 */
		LoopAnalysisManager lam;
		CGSCCAnalysisManager cgam;
		FunctionAnalysisManager fam;
		ModuleAnalysisManager mam;
		mam.registerPass([&] { return CallAnalysis(); });
		mam.registerPass([&] { return EscapeAnalysis(); });
		PassBuilder pb;
		pb.registerModuleAnalyses(mam);
		pb.registerCGSCCAnalyses(cgam);
		pb.registerFunctionAnalyses(fam);
		pb.registerLoopAnalyses(lam);
		pb.crossRegisterProxies(lam, fam, cgam, mam);

		ModulePassManager mpm;
		mpm.addPass(DporPass(&stats, DporPass::Stage::Prepare));
		mpm.addPass(pb.buildPerModuleDefaultPipeline(OptimizationLevel::O1));
		mpm.addPass(DeclareInternalsPass());
		if (!noSpinAssume)
			mpm.addPass(SpinAssumePass(false));
		mpm.addPass(DporPass(&stats, DporPass::Stage::Instrument, unroll));
		mpm.run(*mod, mam);
	} else {
		ModuleInfo modInfo(*mod);
		if (!noGenmcPasses)
			LLVMModule::transformLLVMModule(*mod, modInfo, &conf);
		if (!dumpTransformed.empty())
			LLVMModule::printLLVMModule(*mod, dumpTransformed);

		ModuleAnalysisManager mam;
		PassBuilder pb;
		pb.registerModuleAnalyses(mam);
		ModulePassManager mpm;
		mpm.addPass(DporPass(&stats));
		mpm.run(*mod, mam);
	}

	if (verifyModule(*mod, &errs())) {
		errs() << "dpor-instrument: instrumented module failed verification\n";
		return 1;
	}
	LLVMModule::printLLVMModule(*mod, outputFile);

	if (!quiet) {
		errs() << "dpor-instrument: " << stats.loads << " loads, " << stats.stores
		       << " stores, " << stats.rmws << " atomicrmw, " << stats.cmpxchgs
		       << " cmpxchg instrumented; " << stats.localAccesses
		       << " thread-local accesses left alone; " << stats.movedAllocas
		       << " address-taken locals moved to explored memory\n";
		for (const auto &u : stats.unsupported)
			errs() << "dpor-instrument: warning: NOT explored: " << u << "\n";
	}
	return 0;
}
