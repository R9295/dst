# DPOR exploration for DetHV, built on GenMC's verification core.
#
#   make            build everything into dpor/build/
#   make test       build the test programs and compare against expected execution counts
#
# Produces:
#   build/dpor-instrument   GenMC's IR pipeline + DporPass (pass/DporPass.cpp)
#   build/dpor_rt.o         guest runtime, linked into every instrumented program
#   build/dethv-dpor        the explorer: libdethv + libgenmc
#   build/DporPass.so       the pass alone, as an `opt` plugin (-passes=dpor)
#   build/genmc-on/bin/genmc  the stock GenMC tool (reference results for the tests)
#
# Use ./dpor-cc to compile a program, then build/dethv-dpor <elf> to explore it.
#
# GenMC is built twice from GENMC_SRC: once as it ships (its IR passes need
# EMIT_NA_LABELS=ON), and once as a bare library with EMIT_NA_LABELS=OFF, the mode in
# which the frontend (here: the guest) owns memory.

GENMC_SRC   ?= $(abspath ../genmc)
LLVM_CONFIG ?= llvm-config-23
BUILD       := build
JOBS        ?= $(shell nproc)

LLVM_PREFIX := $(shell $(LLVM_CONFIG) --prefix)
LLVM_INC    := $(shell $(LLVM_CONFIG) --includedir)
LLVM_LIBS   := $(shell $(LLVM_CONFIG) --ldflags --libs)
CLANG       ?= $(LLVM_PREFIX)/bin/clang

CXX      ?= g++
CC       ?= gcc
CXXFLAGS := -std=gnu++23 -O2 -g -Wall -Wextra -Wno-unused-parameter
LLVM_DEFS := -D_GNU_SOURCE -D__STDC_CONSTANT_MACROS -D__STDC_FORMAT_MACROS -D__STDC_LIMIT_MACROS

GENMC_ON  := $(BUILD)/genmc-on
GENMC_OFF := $(BUILD)/genmc-off
DETHV_DIR := $(BUILD)/dethv

.PHONY: all clean test
all: $(BUILD)/dpor-instrument $(BUILD)/dethv-dpor $(BUILD)/dpor_rt.o $(BUILD)/DporPass.so

$(BUILD):
	mkdir -p $(BUILD)

# ---- GenMC -----------------------------------------------------------------------------
# Patches applied once to GENMC_SRC (skipped if already there):
#  - genmc-llvm23: a few one-line fixes so that GenMC v0.20.0 compiles against LLVM 23
#  - genmc-spin-assume-loop-size: the spin-loop pass enumerates all paths through a loop;
#    skip loops too large for that, which whole Rust programs contain
GENMC_PATCHES := $(abspath patches/genmc-llvm23.patch patches/genmc-spin-assume-loop-size.patch patches/genmc-na-error-replay.patch patches/genmc-weak-cas-backward-revisit.patch patches/genmc-worklist-size.patch)
$(BUILD)/.genmc-patched: $(GENMC_PATCHES) | $(BUILD)
	for p in $(GENMC_PATCHES); do \
		git -C $(GENMC_SRC) apply --reverse --check $$p 2>/dev/null || \
			git -C $(GENMC_SRC) apply $$p || exit 1; \
	done
	touch $@

$(GENMC_ON)/.built: $(BUILD)/.genmc-patched | $(BUILD)
	cmake -S $(GENMC_SRC) -B $(GENMC_ON) -DCMAKE_BUILD_TYPE=Release \
		-DLLVM_DIR=$(LLVM_PREFIX)/lib/cmake/llvm -DCMAKE_PREFIX_PATH=$(LLVM_PREFIX)/lib/cmake/llvm
	cmake --build $(GENMC_ON) -j $(JOBS) --target genmc
	touch $@

$(GENMC_OFF)/.built: $(BUILD)/.genmc-patched | $(BUILD)
	cmake -S $(GENMC_SRC) -B $(GENMC_OFF) -DCMAKE_BUILD_TYPE=Release \
		-DBUILD_LLI=OFF -DEMIT_NA_LABELS=OFF
	cmake --build $(GENMC_OFF) -j $(JOBS) --target genmc_lib
	touch $@

# ---- DetHV (the library, built out of tree from the parent Makefile) ---------------------
$(DETHV_DIR)/libdethv.a: $(wildcard ../src/*.c ../src/*.S ../include/*.h) | $(BUILD)
	$(MAKE) -C .. BUILD=dpor/$(DETHV_DIR) dpor/$(DETHV_DIR)/libdethv.a

# ---- instrumentation ---------------------------------------------------------------------
INSTR_FLAGS := $(CXXFLAGS) $(LLVM_DEFS) -DEMIT_NA_LABELS=1 -Ipass -I$(GENMC_SRC)/passes \
               -I$(GENMC_SRC)/genmc -I$(GENMC_ON)/include -isystem $(LLVM_INC)

$(BUILD)/dpor-instrument: tool/dpor-instrument.cpp pass/DporPass.cpp pass/DporPass.h $(GENMC_ON)/.built
	$(CXX) $(INSTR_FLAGS) tool/dpor-instrument.cpp pass/DporPass.cpp \
		$$(find $(GENMC_ON)/passes/CMakeFiles/genmc_passes.dir -name '*.o') \
		$(GENMC_ON)/genmc/libgenmc_lib.a $(LLVM_LIBS) -lpthread -o $@

$(BUILD)/DporPass.so: pass/DporPass.cpp pass/DporPass.h | $(BUILD)
	$(CXX) $(CXXFLAGS) $(LLVM_DEFS) -DDPOR_PASS_PLUGIN -fPIC -shared -Ipass -isystem $(LLVM_INC) \
		pass/DporPass.cpp -o $@

# ---- guest runtime -----------------------------------------------------------------------
$(BUILD)/dpor_rt.o: rt/dpor_rt.c include/dpor_abi.h ../include/dethv_guest.h | $(BUILD)
	$(CC) -O2 -g -Wall -Wextra -fno-stack-protector -Iinclude -I../include -c $< -o $@

# ---- explorer ------------------------------------------------------------------------------
$(BUILD)/dethv-dpor: host/dethv_dpor.cpp include/dpor_abi.h $(DETHV_DIR)/libdethv.a $(GENMC_OFF)/.built
	$(CXX) $(CXXFLAGS) -DEMIT_NA_LABELS=0 -Iinclude -I../include -I$(GENMC_SRC)/genmc \
		-I$(GENMC_OFF)/include host/dethv_dpor.cpp $(DETHV_DIR)/libdethv.a \
		$(GENMC_OFF)/genmc/libgenmc_lib.a -lpthread -o $@

test: all
	bash tests/run_tests.sh

clean:
	rm -rf $(BUILD)
