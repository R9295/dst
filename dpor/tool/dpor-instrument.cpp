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
#include "passes/Transforms/EliminateCASPHIsPass.hpp"
#include "passes/Transforms/EliminateUnusedCodePass.hpp"
#include "passes/Transforms/EscapeCheckerPass.hpp"
#include "passes/Transforms/LocalSimplifyCFGPass.hpp"
#include "passes/Transforms/SpinAssumePass.hpp"

#include <llvm/Bitcode/BitcodeWriter.h>
#include <llvm/IR/LLVMContext.h>
#include <llvm/IR/Module.h>
#include <llvm/IR/Verifier.h>
#include <llvm/Passes/PassBuilder.h>
#include <llvm/Support/CommandLine.h>
#include <llvm/Support/FileSystem.h>
#include <llvm/Support/Signals.h>
#include <llvm/Support/raw_ostream.h>
#include <llvm/Transforms/IPO/FunctionAttrs.h>
#include <llvm/Transforms/IPO/GlobalDCE.h>
#include <llvm/Transforms/IPO/Inliner.h>
#include <llvm/Transforms/Scalar/ADCE.h>
#include <llvm/Transforms/Scalar/JumpThreading.h>
#include <llvm/Transforms/Scalar/LoopDeletion.h>
#include <llvm/Transforms/Scalar/SCCP.h>
#include <llvm/Transforms/Scalar/SROA.h>
#include <llvm/Transforms/Scalar/SimplifyCFG.h>
#include <llvm/Transforms/Utils/LoopSimplify.h>
#include <llvm/Transforms/Utils/Mem2Reg.h>

#include <chrono>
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
static cl::opt<bool> strict("strict",
			    cl::desc("Fail instrumentation if any memory operation is unsupported"),
			    cl::cat(cat));

auto main(int argc, char **argv) -> int
{
	sys::PrintStackTraceOnErrorSignal(argv[0]);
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
	conf.liveness = true;
	conf.bam = true;
	if (unroll >= 0)
		conf.unroll = static_cast<unsigned>(unroll);

	DporStats stats;
	if (dporRustMode()) {
		/*
		 * Rust: avoid LLVM's full O1 pipeline (GVN/EarlyCSE/DSE/InstCombine can fold,
		 * hoist, or eliminate relaxed atomics and hide concurrency bugs). Run a
		 * concurrency-safe pipeline matching GenMC's own transforms: cost-bounded
		 * inlining so spin loops expose their callees, SROA/mem2reg + CFG/loop
		 * canonicalization so SpinAssumePass sees clean SSA loops, then spin-assume
		 * and DPOR instrumentation.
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

		const bool logStages = std::getenv("DPOR_TIME_PASSES") != nullptr;
		auto runStage = [&](const char *label, ModulePassManager &&stageMpm) {
			auto t0 = std::chrono::steady_clock::now();
			stageMpm.run(*mod, mam);
			if (logStages) {
				double s = std::chrono::duration<double>(
						   std::chrono::steady_clock::now() - t0)
						   .count();
				errs() << "dpor-instrument: [stage] " << label << ": "
				       << format("%.2f", s) << "s (funcs=" << mod->size() << ")\n";
			}
		};

		{
			ModulePassManager s;
			s.addPass(DporPass(&stats, DporPass::Stage::Prepare));
			s.addPass(DeclareInternalsPass());
			runStage("Prepare", std::move(s));
		}
		{
			ModulePassManager s;
			FunctionPassManager preFpm;
			preFpm.addPass(SROAPass(SROAOptions::PreserveCFG));
			preFpm.addPass(PromotePass());
			preFpm.addPass(LocalSimplifyCFGPass());
			s.addPass(createModuleToFunctionPassAdaptor(std::move(preFpm)));
			runStage("PreSROA", std::move(s));
		}
		{
			ModulePassManager s;
			s.addPass(ModuleInlinerWrapperPass(getInlineParams(75)));
			s.addPass(GlobalDCEPass());
			runStage("CGSCCInliner", std::move(s));
		}
		{
			ModulePassManager s;
			FunctionPassManager fpm;
			fpm.addPass(SROAPass(SROAOptions::PreserveCFG));
			fpm.addPass(PromotePass());
			fpm.addPass(LocalSimplifyCFGPass());
			fpm.addPass(LoopSimplifyPass());
			fpm.addPass(createFunctionToLoopPassAdaptor(LoopDeletionPass()));
			fpm.addPass(SCCPPass());
			fpm.addPass(JumpThreadingPass());
			fpm.addPass(SCCPPass());
			fpm.addPass(ADCEPass());
			fpm.addPass(SimplifyCFGPass(SimplifyCFGOptions().speculateBlocks(false)));
			fpm.addPass(LoopSimplifyPass());
			fpm.addPass(createFunctionToLoopPassAdaptor(LoopDeletionPass()));
			fpm.addPass(SimplifyCFGPass(SimplifyCFGOptions().speculateBlocks(false)));
			fpm.addPass(ADCEPass());
			fpm.addPass(SimplifyCFGPass(SimplifyCFGOptions().speculateBlocks(false)));
			fpm.addPass(EliminateCASPHIsPass());
			fpm.addPass(JumpThreadingPass());
			fpm.addPass(EliminateUnusedCodePass());
			s.addPass(createModuleToFunctionPassAdaptor(std::move(fpm)));
			runStage("Cleanups", std::move(s));
		}
		if (!noSpinAssume) {
			ModulePassManager s;
			s.addPass(DeclareInternalsPass());
			s.addPass(SpinAssumePass(true));
			runStage("SpinAssume", std::move(s));
		}
		/* Infer captures(none) so moveEscapingAllocas does not move every &self / sret
		 * stack temporary into the explored arena; DporPass clears Memory/NoSync attrs
		 * after instrumentation so backend codegen never hoists/CSEs hook calls. */
		{
			ModulePassManager s;
			s.addPass(createModuleToPostOrderCGSCCPassAdaptor(
				PostOrderFunctionAttrsPass()));
			runStage("FunctionAttrs", std::move(s));
		}
		{
			ModulePassManager s;
			s.addPass(DporPass(&stats, DporPass::Stage::Instrument, unroll));
			runStage("Instrument", std::move(s));
		}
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
	if (StringRef(outputFile).ends_with(".bc")) {
		std::error_code ec;
		raw_fd_ostream out(outputFile, ec, sys::fs::OF_None);
		if (ec) {
			errs() << "dpor-instrument: cannot write " << outputFile << ": "
			       << ec.message() << "\n";
			return 1;
		}
		WriteBitcodeToFile(*mod, out);
	} else {
		LLVMModule::printLLVMModule(*mod, outputFile);
	}

	if (!quiet) {
		errs() << "dpor-instrument: " << stats.loads << " atomic loads, " << stats.stores
		       << " atomic stores, " << stats.naLoads << " plain loads, " << stats.naStores
		       << " plain stores, " << stats.rmws << " atomicrmw, " << stats.cmpxchgs
		       << " cmpxchg, " << stats.fences << " fences instrumented; "
		       << stats.localAccesses << " thread-local accesses left alone; "
		       << stats.movedAllocas << " address-taken locals moved to explored memory\n";
	}
	for (const auto &u : stats.unsupported)
		errs() << "dpor-instrument: warning: NOT explored: " << u << "\n";
	if (strict && !stats.unsupported.empty()) {
		errs() << "dpor-instrument: error: --strict set and " << stats.unsupported.size()
		       << " unsupported operation(s) were encountered\n";
		return 1;
	}
	return 0;
}
