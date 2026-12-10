/*
 * dethv-dpor: explore every thread interleaving of a program with GenMC's DPOR, running
 * the program natively inside DetHV.
 *
 *   guest  : the program, instrumented by dpor-instrument and linked with rt/dpor_rt.c.
 *            Each thread stops before every visible action and reports it (dpor_abi.h).
 *   here   : GenMC's verification core (libgenmc, built with EMIT_NA_LABELS=OFF, i.e. the
 *            frontend owns memory) decides which thread runs next and what each access
 *            reads. DetHV supplies the two things a stateless model checker needs from
 *            its execution engine: an exact reset (snapshot restore) and a guest that
 *            does nothing we did not ask for (single vCPU, no preemption).
 *
 * One execution = restore the snapshot taken at the start of the explored region, then
 * answer DPOR_HC_EVENT hypercalls until GenMC says the execution is complete or blocked.
 */
#include "dethv.h"
#include "dpor_abi.h"

#include "genmc/Support/RMWOps.hpp"
#include "genmc/Verification/Config.hpp"
#include "genmc/Verification/GenMCDriver.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cinttypes>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <format>
#include <map>
#include <memory>
#include <limits>
#include <optional>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace {

struct Options {
	ModelType model = ModelType::SC;
	bool keepGoing = false;
	bool trace = false;
	bool printGraphs = false;
	bool printBlocked = false;
	bool showOutput = false;
	bool outcomes = false;
	bool lockOpt = true;
	uint64_t maxEvents = 20000;  /* per run; more means some thread never stops */
	uint64_t maxRuns = 0;
	size_t ramMiB = 256;
	std::string guest;
	std::vector<char *> guestArgv;
};

const char *const opNames[DPOR_OP_LAST] = {
	"none",	      "load",	       "store",	       "rmw",	      "cas",
	"create",     "join",	       "finish",       "kill",	      "assume-fail",
	"loop-begin", "spin-start",    "fai-spin-end", "lock-spin-end", "mutex-init",
	"lock",	      "trylock",       "unlock",       "mutex-destroy", "error",
	"futex-wait"};

[[noreturn]] void fatal(const std::string &msg)
{
	std::fprintf(stderr, "[dethv-dpor] fatal: %s\n", msg.c_str());
	std::exit(2);
}

class Explorer {
public:
	Explorer(const Options &opts, dethv_vm_t *vm, GenMCDriver *driver)
		: opts_(opts), vm_(vm), driver_(driver)
	{}

	/* ---- hypercalls -------------------------------------------------------------- */

	static auto onHypercall(void *ctx, dethv_vm_t * /*vm*/, uint64_t nr, const uint64_t args[6],
				bool *stop) -> uint64_t
	{
		auto *self = static_cast<Explorer *>(ctx);
		switch (nr) {
		case DPOR_HC_INIT:
			return self->onInit(args[0], args[1]);
		case DPOR_HC_EVENT:
			return self->onEvent(args[0], args[1], args[2], args[3], stop);
		default:
			return static_cast<uint64_t>(-ENOSYS);
		}
	}

	/* ---- per-execution driving --------------------------------------------------- */

	enum class End { None, Finished, Blocked, Error };

	void startExecution()
	{
		threads_.clear();
		actions_.clear();
		addThread(0);
		threads_[0].state = Thread::Running;
		cur_ = 0;
		end_ = End::None;
		aborted_ = false;
		eventsThisRun_ = 0;
		boundHit_ = false;
		known_.clear();
	}

	/* The run ended with a thread still waiting for a lock, a futex or a polled location:
	 * nothing in this execution will ever let it continue */
	[[nodiscard]] auto deadlocked() const -> std::optional<std::string>
	{
		if (end_ != End::Blocked || aborted_)
			return std::nullopt;
		/* A thread stopped by an assume (GenMC's spin-loop assumes included) or at the
		 * loop bound may be whom the others wait for; such a run is a pruned branch of
		 * the exploration, not a deadlock of the program */
		if (boundHit_)
			return std::nullopt;
		for (const auto &t : threads_)
			if (t.state == Thread::Blocked || (t.state == Thread::Parked && !t.tried))
				return std::nullopt; /* the latter: GenMC stopped scheduling a thread
						      * it found to be in a spin loop */
		for (size_t i = 0; i < threads_.size(); i++) {
			const auto &t = threads_[i];
			if (t.state != Thread::Parked || !t.waiting)
				continue;
			const auto op = DPOR_DESC_OP(t.desc);
			if (op == DPOR_OP_MUTEX_LOCK)
				return std::format("deadlock: thread {} waits forever for a lock", i);
			if (op == DPOR_OP_FUTEX_WAIT || op == DPOR_OP_LOAD)
				return std::format("deadlock: thread {} waits forever for a wake-up or for a "
						   "value to change",
						   i);
		}
		return std::nullopt;
	}

	[[nodiscard]] auto initialised() const -> bool { return inited_; }
	[[nodiscard]] auto end() const -> End { return end_; }
	[[nodiscard]] auto internalError() const -> const std::string & { return internalError_; }
	[[nodiscard]] auto eventsThisRun() const -> uint64_t { return eventsThisRun_; }
	[[nodiscard]] auto boundHit() const -> bool { return boundHit_; }
	[[nodiscard]] auto currentThread() const -> int { return cur_; }
	[[nodiscard]] auto numThreads() const -> size_t { return threads_.size(); }

	/* The guest stopped on its own (exit, crash) while thread cur_ was running */
	void guestTerminated(const std::optional<std::string> &failure)
	{
		if (failure && !opts_.keepGoing) {
			auto r = driver_->handleError(nullptr, pos(cur_), *failure);
			advance(cur_, r.count);
			return;
		}
		auto r = driver_->handleThreadFinish(nullptr, pos(cur_), SVal(0));
		advance(cur_, r.count);
		threads_[cur_].state = Thread::Finished;
	}

private:
	struct Thread {
		enum State { Unstarted, Running, Parked, Finished, Blocked } state = Unstarted;
		uint64_t desc = 0, a = 0, b = 0, c = 0; /* next action, valid while Parked */
		bool waiting = false; /* GenMC parked it at a lock or a waiting read */
		bool tried = false;   /* its pending action was attempted (and GenMC said retry) */
	};
	struct Region {
		uint64_t start, size;
		SAddr base;
	};
	enum class Outcome {
		Resume, /* done; the thread runs on to its next action */
		Retry,	/* GenMC blocked the thread at this action; it stays pending */
		Gone,	/* done; the thread does not continue in this execution */
		Abort	/* error or inconsistent execution; GenMC will end the run */
	};

	void addThread(int tid)
	{
		if (std::cmp_less(tid, threads_.size()))
			return;
		if (std::cmp_not_equal(tid, threads_.size()))
			fatal(std::format("GenMC created thread {} out of order", tid));
		threads_.emplace_back();
		actions_.emplace_back(ActionKind::NonLoad, Event(tid, 0));
	}

	[[nodiscard]] auto pos(int tid) const -> Event { return actions_[tid].event; }
	void advance(int tid, unsigned count) { actions_[tid].event.index += static_cast<int>(count); }

	auto fail(const std::string &msg) -> Outcome
	{
		if (internalError_.empty())
			internalError_ = msg;
		return Outcome::Abort;
	}

	auto readGuest(uint64_t addr, unsigned size, uint64_t *out) -> bool
	{
		*out = 0;
		return dethv_read_virt(vm_, addr, out, size) == 0;
	}

	auto toSAddr(uint64_t addr, unsigned size) const -> std::optional<SAddr>
	{
		for (const auto &r : regions_)
			if (addr >= r.start && addr + size <= r.start + r.size)
				return r.base + ASize(addr - r.start);
		return std::nullopt;
	}

	static auto maskOf(unsigned size) -> uint64_t
	{
		return size >= 8 ? ~0ULL : ((1ULL << (size * 8)) - 1);
	}

	/* Plain accesses are explored too; GenMC must not see them as non-atomic */
	static auto ordOf(uint64_t desc) -> MemOrdering
	{
		auto ord = DPOR_DESC_ORD(desc);
		return ord == DPOR_ORD_PLAIN ? MemOrdering::Relaxed : static_cast<MemOrdering>(ord);
	}

	static auto kindOf(unsigned op) -> ActionKind
	{
		switch (op) {
		case DPOR_OP_LOAD:
		case DPOR_OP_RMW:
		case DPOR_OP_CAS:
		case DPOR_OP_MUTEX_LOCK:
		case DPOR_OP_MUTEX_TRYLOCK:
		case DPOR_OP_FUTEX_WAIT:
			return ActionKind::Load;
		default:
			return ActionKind::NonLoad;
		}
	}

	auto onInit(uint64_t ptr, uint64_t len) -> uint64_t
	{
		struct dpor_init init;
		if (inited_ || len != sizeof(init) || dethv_read_virt(vm_, ptr, &init, sizeof(init)) != 0)
			return static_cast<uint64_t>(-EINVAL);
		if (init.version != DPOR_ABI_VERSION || init.max_threads != DPOR_MAX_THREADS ||
		    init.num_regions > DPOR_MAX_REGIONS)
			return static_cast<uint64_t>(-EINVAL);

		slotsVa_ = init.slots;
		for (uint32_t i = 0; i < init.num_regions; i++) {
			const auto &r = init.regions[i];
			auto base = driver_->allocateGlobal(ASize(r.size), 4096);
			regions_.push_back({r.start, r.size, base});
			if (opts_.trace)
				std::fprintf(stderr,
					     "[dethv-dpor] explored region %u: guest 0x%" PRIx64
					     " + 0x%" PRIx64 "\n",
					     i, r.start, r.size);
		}
		inited_ = true;
		return 0;
	}

	auto onEvent(uint64_t desc, uint64_t a, uint64_t b, uint64_t c, bool *stop) -> uint64_t
	{
		auto op = DPOR_DESC_OP(desc);
		if (!inited_ || op == DPOR_OP_NONE || op >= DPOR_OP_LAST) {
			fail(std::format("malformed event from the guest (op {})", op));
			*stop = true;
			end_ = End::Error;
			return static_cast<uint64_t>(cur_);
		}

		auto &t = threads_[cur_];
		t.state = Thread::Parked;
		t.desc = desc;
		t.a = a;
		t.b = b;
		t.tried = false;
		t.c = c;
		actions_[cur_].kind = kindOf(op);
		return decide(stop);
	}

	/* Every live thread is parked at its next action (or has not started): pick one */
	auto decide(bool *stop) -> uint64_t
	{
		for (;;) {
			/* A new thread first runs up to its own first action */
			for (size_t i = 0; i < threads_.size(); i++) {
				if (threads_[i].state == Thread::Unstarted) {
					threads_[i].state = Thread::Running;
					cur_ = static_cast<int>(i);
					return i;
				}
			}

			auto next = driver_->scheduleNext(actions_);
			if (!std::holds_alternative<int>(next) || aborted_ || !internalError_.empty()) {
				end_ = std::holds_alternative<GenMCDriver::Finished>(next)
					       ? End::Finished
					       : std::holds_alternative<GenMCDriver::Blocked>(next)
							 ? End::Blocked
							 : End::Error;
				if (opts_.trace)
					std::fprintf(stderr, "[dethv-dpor]   run ends: GenMC says %s%s\n",
						     end_ == End::Finished ? "finished" : end_ == End::Blocked ? "blocked" : "error",
						     aborted_ ? " (after an aborted action)" : "");
				*stop = true;
				return static_cast<uint64_t>(cur_);
			}

			auto tid = std::get<int>(next);
			if (std::cmp_greater_equal(tid, threads_.size()) ||
			    threads_[tid].state != Thread::Parked) {
				fail(std::format("GenMC scheduled thread {}, which is not waiting at an "
						 "action",
						 tid));
				continue;
			}

			const auto outcome = perform(tid);
			if (opts_.trace && outcome != Outcome::Resume)
				std::fprintf(stderr, "[dethv-dpor]     -> %s\n",
					     outcome == Outcome::Retry ? "thread blocked here, will retry"
					     : outcome == Outcome::Gone ? "thread does not continue"
									 : "execution invalid or error");
			switch (outcome) {
			case Outcome::Resume:
				threads_[tid].state = Thread::Running;
				cur_ = tid;
				return static_cast<uint64_t>(tid);
			case Outcome::Retry:
			case Outcome::Gone:
				break;
			case Outcome::Abort:
				aborted_ = true;
				break;
			}
		}
	}

	/* Unpacks a handler result: the value on success, else how the action ended */
	template <typename T>
	auto unpack(int tid, const GenMCDriver::HandleResult<T> &res, Outcome &out) -> const T *
	{
		advance(tid, res.count);
		if (const auto *v = std::get_if<T>(&res.result))
			return v;
		out = std::holds_alternative<GenMCDriver::Reset>(res.result) ? Outcome::Retry
									      : Outcome::Abort;
		return nullptr;
	}

	void remember(uint64_t addr, unsigned size, uint64_t val)
	{
		for (unsigned i = 0; i < size; i++)
			known_[addr + i] = (val >> (8 * i)) & 0xff;
	}

	/* Explored stores also land in guest memory, for the uninstrumented code that reads it */
	void store(uint64_t addr, unsigned size, uint64_t val)
	{
		if (dethv_write_virt(vm_, addr, &val, size) != 0)
			fail("cannot write guest memory");
		remember(addr, size, val);
	}

	void deliver(int tid, uint64_t r, uint64_t r2 = 0)
	{
		struct dpor_slot slot = {r, r2};
		if (dethv_write_virt(vm_, slotsVa_ + tid * sizeof(slot), &slot, sizeof(slot)) != 0)
			fail("cannot write a thread's result slot");
	}

	void traceEvent(int tid, const Thread &t, const char *suffix)
	{
		std::fprintf(stderr, "[dethv-dpor]   T%d (%d,%d) %-12s a=0x%" PRIx64 " b=0x%" PRIx64 "%s\n",
			     tid, tid, pos(tid).index, opNames[DPOR_DESC_OP(t.desc)], t.a, t.b, suffix);
	}

	auto lockAnnotation() const -> std::optional<Annotation>
	{
		if (!opts_.lockOpt)
			return std::nullopt;
		/* "the lock read is useful only if it does not see the lock taken", as GenMC's
		 * own frontend annotates mutex acquisitions (enables in-place revisiting) */
		return Annotation{AssumeType::Spinloop,
				  Annotation::ExprVP(
					  NeExpr<ModuleVarID>::create(
						  RegisterExpr<ModuleVarID>::create(ASize(4).getBits(), 1U),
						  ConcreteExpr<ModuleVarID>::create(ASize(4).getBits(),
										    SVal(1)))
						  .release())};
	}

	/*
	 * A read that only returns once the location no longer holds `expected` (a futex
	 * wait). With in-place revisiting GenMC parks
	 * the thread at the read itself; otherwise the thread is blocked for good and
	 * GenMC explores the executions in which the read sees another value.
	 */
	auto performWaitingRead(int tid, SAddr addr, ASize asize, MemOrdering ord, uint64_t mem,
				uint64_t expected, Outcome &out) -> std::optional<uint64_t>
	{
		auto &t = threads_[tid];
		const auto mask = maskOf(asize.get());
		const EventDeps noDeps{};
		std::optional<Annotation> annot;
		if (opts_.lockOpt)
			annot = Annotation{
				AssumeType::User,
				Annotation::ExprVP(NeExpr<ModuleVarID>::create(
							   RegisterExpr<ModuleVarID>::create(asize.getBits(), 1U),
							   ConcreteExpr<ModuleVarID>::create(
								   asize.getBits(), SVal(expected & mask)))
							   .release())};
		auto r = driver_->handleRead(nullptr, pos(tid), SVal(mem), ord, addr, asize, nullptr,
					     annot, noDeps);
		const auto *v = unpack(tid, r, out);
		if (!v)
			return std::nullopt;
		if ((v->get() & mask) == (expected & mask)) {
			auto b = driver_->handleAssume(nullptr, pos(tid), AssumeType::User);
			if (unpack(tid, b, out)) {
				t.state = Thread::Blocked;
				out = Outcome::Gone;
			}
			return std::nullopt;
		}
		return v->get() & mask;
	}

	auto perform(int tid) -> Outcome
	{
		auto out = performOp(tid);
		auto &t = threads_[tid];
		const auto op = DPOR_DESC_OP(t.desc);
		t.tried = out == Outcome::Retry;
		t.waiting = out == Outcome::Retry &&
			    (op == DPOR_OP_MUTEX_LOCK || op == DPOR_OP_FUTEX_WAIT || op == DPOR_OP_LOAD);
		return out;
	}

	auto performOp(int tid) -> Outcome
	{
		auto &t = threads_[tid];
		const auto op = DPOR_DESC_OP(t.desc);
		const auto size = DPOR_DESC_SIZE(t.desc);
		const EventDeps noDeps{};
		Outcome out = Outcome::Abort;

		if (++eventsThisRun_ > opts_.maxEvents)
			return fail(std::format(
				"a run issued more than {} events: some thread loops without end in this "
				"schedule (a spin or polling loop). Bound such loops with --unroll N when "
				"instrumenting, or raise --max-events",
				opts_.maxEvents));
		if (opts_.trace)
			traceEvent(tid, t, "");

		/* Memory operations: locate the bytes and fetch what guest memory holds. GenMC
		 * takes that as the location's initial value the first time it meets it. */
		std::optional<SAddr> addr;
		uint64_t mem = 0;
		const bool isMemOp = op == DPOR_OP_LOAD || op == DPOR_OP_STORE || op == DPOR_OP_RMW ||
				     op == DPOR_OP_CAS || op == DPOR_OP_FUTEX_WAIT ||
				     (op >= DPOR_OP_MUTEX_INIT && op <= DPOR_OP_MUTEX_DESTROY);
		if (isMemOp) {
			if (size != 1 && size != 2 && size != 4 && size != 8)
				return fail(std::format("unsupported access size {}", size));
			addr = toSAddr(t.a, size);
			if (!addr || !readGuest(t.a, size, &mem))
				return fail(std::format("access outside the explored memory: 0x{:x}", t.a));

			/* Uninstrumented code (a plain store, memcpy, libc) may have written this
			 * location since we last saw it. GenMC learns of that as a non-atomic
			 * store by this thread, whose value is whatever memory holds now. */
			bool changed = false;
			for (unsigned i = 0; i < size; i++) {
				auto it = known_.find(t.a + i);
				changed |= it != known_.end() && it->second != ((mem >> (8 * i)) & 0xff);
			}
			if (changed) {
				auto r = driver_->handleNAStore(nullptr, pos(tid), *addr, ASize(size), noDeps);
				if (!unpack(tid, r, out))
					return out;
			}
			remember(t.a, size, mem);
		}
		const auto asize = ASize(size);
		const auto ord = ordOf(t.desc);

		switch (op) {
		case DPOR_OP_LOAD: {
			auto r = driver_->handleRead(nullptr, pos(tid), SVal(mem), ord, *addr, asize,
						     nullptr, std::nullopt, noDeps);
			const auto *v = unpack(tid, r, out);
			if (!v)
				return out;
			const uint64_t val = v->get() & maskOf(size);
			deliver(tid, val);
			return Outcome::Resume;
		}
		case DPOR_OP_STORE: {
			auto r = driver_->handleWrite(nullptr, pos(tid), SVal(mem), ord, *addr, asize,
						      SVal(t.b), WriteAttr::None, noDeps);
			if (!unpack(tid, r, out))
				return out;
			store(t.a, size, t.b);
			return Outcome::Resume;
		}
		case DPOR_OP_RMW: {
			const auto binop = static_cast<RMWBinOp>(DPOR_DESC_AUX(t.desc));
			auto r = driver_->handleFaiRead(nullptr, pos(tid), SVal(mem), ord, *addr, asize,
							binop, SVal(t.b), WriteAttr::None, nullptr,
							std::nullopt, noDeps, noDeps);
			const auto *v = unpack(tid, r, out);
			if (!v)
				return out;
			const auto old = *v;
			const auto newVal = executeRMWBinOp(old, SVal(t.b), asize, binop);
			auto w = driver_->handleFaiWrite(nullptr, pos(tid), SVal(mem), ord, *addr, asize,
							 newVal, WriteAttr::None, noDeps);
			if (!unpack(tid, w, out))
				return Outcome::Abort;
			store(t.a, size, newVal.get());
			deliver(tid, old.get() & maskOf(size));
			return Outcome::Resume;
		}
		case DPOR_OP_CAS: {
			const auto failOrd = DPOR_DESC_AUX(t.desc) == DPOR_ORD_PLAIN
						     ? MemOrdering::Relaxed
						     : static_cast<MemOrdering>(DPOR_DESC_AUX(t.desc));
			/* A weak compare-and-swap is explored as a strong one: a spurious failure
			 * only ever makes the program retry */
			const bool weak = false;
			auto r = driver_->handleCasRead(nullptr, pos(tid), SVal(mem), ord, failOrd, *addr,
							asize, SVal(t.b), SVal(t.c), WriteAttr::None, weak,
							nullptr, std::nullopt, noDeps, noDeps);
			const auto *v = unpack(tid, r, out);
			if (!v)
				return out;
			const auto res = *v;
			if (res.success) {
				auto w = driver_->handleCasWrite(nullptr, pos(tid), SVal(mem), ord, *addr,
								 asize, SVal(t.c), WriteAttr::None, noDeps);
				if (!unpack(tid, w, out))
					return Outcome::Abort;
				store(t.a, size, t.c);
			}
			deliver(tid, res.val.get() & maskOf(size), res.success ? 1 : 0);
			return Outcome::Resume;
		}
		case DPOR_OP_THREAD_CREATE: {
			ThreadInfo info(-1, tid, static_cast<unsigned>(t.a), SVal(t.b),
					std::format("thread@0x{:x}", t.a));
			auto r = driver_->handleThreadCreate(nullptr, pos(tid), info, noDeps);
			const auto *child = unpack(tid, r, out);
			if (!child)
				return out;
			if (*child >= DPOR_MAX_THREADS)
				return fail("the program creates more threads than DPOR_MAX_THREADS");
			addThread(*child);
			deliver(tid, static_cast<uint64_t>(*child));
			return Outcome::Resume;
		}
		case DPOR_OP_THREAD_JOIN: {
			auto r = driver_->handleThreadJoin(nullptr, pos(tid), static_cast<int>(t.a), noDeps);
			const auto *v = unpack(tid, r, out);
			if (!v)
				return out;
			deliver(tid, v->get());
			return Outcome::Resume;
		}
		case DPOR_OP_THREAD_FINISH: {
			auto r = driver_->handleThreadFinish(nullptr, pos(tid), SVal(t.a));
			if (!unpack(tid, r, out))
				return out;
			t.state = Thread::Finished;
			return Outcome::Gone;
		}
		case DPOR_OP_THREAD_KILL: {
			boundHit_ = true; /* the only source of kills is the loop bound */
			auto r = driver_->handleThreadKill(nullptr, pos(tid));
			if (!unpack(tid, r, out))
				return out;
			t.state = Thread::Finished;
			return Outcome::Gone;
		}
		case DPOR_OP_ASSUME_FAIL: {
			auto r = driver_->handleAssume(nullptr, pos(tid), static_cast<AssumeType>(t.a));
			if (!unpack(tid, r, out))
				return out;
			t.state = Thread::Blocked; /* for the rest of this execution */
			return Outcome::Gone;
		}
		case DPOR_OP_LOOP_BEGIN: {
			auto r = driver_->handleLoopBegin(nullptr, pos(tid));
			return unpack(tid, r, out) ? Outcome::Resume : out;
		}
		case DPOR_OP_SPIN_START: {
			auto r = driver_->handleSpinStart(nullptr, pos(tid));
			return unpack(tid, r, out) ? Outcome::Resume : out;
		}
		case DPOR_OP_FAI_ZNE_SPIN_END: {
			auto r = driver_->handleFaiZNESpinEnd(nullptr, pos(tid));
			return unpack(tid, r, out) ? Outcome::Resume : out;
		}
		case DPOR_OP_LOCK_ZNE_SPIN_END: {
			auto r = driver_->handleLockZNESpinEnd(nullptr, pos(tid));
			return unpack(tid, r, out) ? Outcome::Resume : out;
		}
		case DPOR_OP_MUTEX_INIT:
		case DPOR_OP_MUTEX_DESTROY: {
			/* As in GenMC's frontend: a plain write of 0 (init) or -1 (destroy) */
			auto r = driver_->handleNAStore(nullptr, pos(tid), *addr, asize, noDeps);
			if (!unpack(tid, r, out))
				return out;
			uint32_t v = op == DPOR_OP_MUTEX_INIT ? 0U : ~0U;
			if (dethv_write_virt(vm_, t.a, &v, sizeof(v)) != 0)
				return fail("cannot write mutex state");
			deliver(tid, 0);
			return Outcome::Resume;
		}
		case DPOR_OP_MUTEX_LOCK: {
			auto r = driver_->handleLockCasRead(nullptr, pos(tid), SVal(mem), *addr, asize,
							    lockAnnotation(), noDeps);
			const auto *v = unpack(tid, r, out);
			if (!v)
				return out;
			if (v->get() != 0) {
				/* Taken, and GenMC did not block the read itself */
				auto b = driver_->handleAssume(nullptr, pos(tid), AssumeType::Spinloop);
				if (!unpack(tid, b, out))
					return out;
				t.state = Thread::Blocked;
				return Outcome::Gone;
			}
			auto w = driver_->handleLockCasWrite(nullptr, pos(tid), *addr, asize, noDeps);
			if (!unpack(tid, w, out))
				return Outcome::Abort;
			store(t.a, size, 1);
			deliver(tid, 0);
			return Outcome::Resume;
		}
		case DPOR_OP_MUTEX_TRYLOCK: {
			auto r = driver_->handleTrylockCasRead(nullptr, pos(tid), SVal(mem), *addr, asize,
							       std::nullopt, noDeps);
			const auto *v = unpack(tid, r, out);
			if (!v)
				return out;
			const bool acquired = v->get() == 0;
			if (acquired) {
				auto w = driver_->handleTrylockCasWrite(nullptr, pos(tid), *addr, asize,
									noDeps);
				if (!unpack(tid, w, out))
					return Outcome::Abort;
				store(t.a, size, 1);
			}
			deliver(tid, acquired ? 0 : 1);
			return Outcome::Resume;
		}
		case DPOR_OP_MUTEX_UNLOCK: {
			auto r = driver_->handleUnlockWrite(nullptr, pos(tid), SVal(mem),
							    MemOrdering::Release, *addr, asize, SVal(0),
							    WriteAttr::None, noDeps);
			if (!unpack(tid, r, out))
				return out;
			store(t.a, size, 0);
			deliver(tid, 0);
			return Outcome::Resume;
		}
		case DPOR_OP_FUTEX_WAIT: {
			if (!performWaitingRead(tid, *addr, asize, ord, mem, t.b, out))
				return out;
			deliver(tid, 0);
			return Outcome::Resume;
		}
		case DPOR_OP_ERROR: {
			std::string msg(t.b < 1024 ? t.b : 1024, '\0');
			if (!msg.empty() && dethv_read_virt(vm_, t.a, msg.data(), msg.size()) != 0)
				msg = "(unreadable message)";
			auto r = driver_->handleError(nullptr, pos(tid), msg);
			unpack(tid, r, out);
			return Outcome::Abort;
		}
		default:
			return fail(std::format("unhandled operation {}", op));
		}
	}

	const Options &opts_;
	dethv_vm_t *vm_;
	GenMCDriver *driver_;

	bool inited_ = false;
	uint64_t slotsVa_ = 0;
	std::vector<Region> regions_;

	std::vector<Thread> threads_;
	std::vector<Action> actions_; /* GenMC's view: next action kind + last event, per thread */
	int cur_ = 0;
	End end_ = End::None;
	bool aborted_ = false;
	uint64_t eventsThisRun_ = 0;
	bool boundHit_ = false; /* a thread was stopped at the loop bound in this run */
	std::string internalError_;
	std::unordered_map<uint64_t, uint8_t> known_; /* guest memory bytes as we last saw them */
};

void usage(const char *argv0)
{
	std::fprintf(stderr,
		     "Usage: %s [options] <instrumented-elf> [guest args...]\n"
		     "  --model <sc|tso|ra|rc11>  Memory model to explore under (default: sc)\n"
		     "  --keep-going              Do not stop at the first failing execution\n"
		     "  --print-graphs            Print the execution graph of every complete execution\n"
		     "  --print-blocked           Print the graphs of blocked executions as well\n"
		     "  --print-outcomes          Histogram of the program's stdout over all complete executions\n"
		     "  --show-output             Pass the guest's stdout/stderr through\n"
		     "  --trace                   Log every event as it is added to the graph\n"
		     "  --max-runs <N>            Stop after N guest runs\n"
		     "  --max-events <N>          Give up when one run issues more than N events (default 20000)\n"
		     "  --no-lock-opt             Do not annotate lock acquisitions (more blocked runs)\n"
		     "  --ram <MiB>               Guest RAM (default 256)\n",
		     argv0);
}

auto parseArgs(int argc, char **argv) -> Options
{
	Options o;
	int i = 1;
	for (; i < argc; i++) {
		std::string a = argv[i];
		if (a == "--model" && i + 1 < argc) {
			std::string m = argv[++i];
			if (m == "sc")
				o.model = ModelType::SC;
			else if (m == "tso")
				o.model = ModelType::TSO;
			else if (m == "ra")
				o.model = ModelType::RA;
			else if (m == "rc11")
				o.model = ModelType::RC11;
			else
				fatal("unknown model " + m + " (dependency-tracking models are not supported)");
		} else if (a == "--keep-going") {
			o.keepGoing = true;
		} else if (a == "--print-graphs") {
			o.printGraphs = true;
		} else if (a == "--print-blocked") {
			o.printBlocked = true;
		} else if (a == "--show-output") {
			o.showOutput = true;
		} else if (a == "--print-outcomes") {
			o.outcomes = true;
		} else if (a == "--trace") {
			o.trace = true;
		} else if (a == "--no-lock-opt") {
			o.lockOpt = false;
		} else if (a == "--max-events" && i + 1 < argc) {
			o.maxEvents = std::strtoull(argv[++i], nullptr, 0);
		} else if (a == "--max-runs" && i + 1 < argc) {
			o.maxRuns = std::strtoull(argv[++i], nullptr, 0);
		} else if (a == "--ram" && i + 1 < argc) {
			o.ramMiB = std::strtoull(argv[++i], nullptr, 0);
		} else if (a == "-h" || a == "--help") {
			usage(argv[0]);
			std::exit(0);
		} else if (a == "--") {
			++i;
			break;
		} else if (!a.empty() && a[0] == '-') {
			usage(argv[0]);
			fatal("unknown option " + a);
		} else {
			break;
		}
	}
	if (i >= argc) {
		usage(argv[0]);
		std::exit(2);
	}
	if (o.outcomes && o.showOutput)
		fatal("--print-outcomes needs the guest's output captured; drop --show-output");
	o.guest = argv[i];
	for (; i < argc; i++)
		o.guestArgv.push_back(argv[i]);
	return o;
}

auto stderrOf(dethv_vm_t *vm) -> std::string
{
	size_t len = 0;
	const auto *buf = dethv_get_stderr(vm, &len);
	std::string s(reinterpret_cast<const char *>(buf), buf ? len : 0);
	while (!s.empty() && (s.back() == '\n' || s.back() == '\0'))
		s.pop_back();
	return s;
}

auto stdoutOf(dethv_vm_t *vm) -> std::string
{
	size_t len = 0;
	const auto *buf = dethv_get_stdout(vm, &len);
	return {reinterpret_cast<const char *>(buf), buf ? len : 0};
}

/* Why the guest stopped by itself; nullopt for a clean exit */
auto describeStop(dethv_vm_t *vm, const dethv_run_result_t &res) -> std::optional<std::string>
{
	if (res.reason == DETHV_STOP_EXITED && res.exit_code == 0)
		return std::nullopt;

	std::string what = res.reason == DETHV_STOP_EXITED
				   ? std::format("guest exited with status {}", res.exit_code)
				   : std::format("guest stopped with {} at rip 0x{:x}",
						 dethv_stop_reason_str(res.reason), res.fault_rip);
	auto err = stderrOf(vm);
	if (!err.empty())
		what += ": " + err;
	return what;
}

} // namespace

auto main(int argc, char **argv) -> int
{
	auto opts = parseArgs(argc, argv);

	/* GenMC */
	Config conf;
	conf.mode = ExplorationMode::verify;
	conf.model = opts.model;
	conf.isDepTrackingModel = isDepTracking(opts.model);
	conf.schedulePolicy = SchedulePolicy::WF;
	conf.ipr = opts.lockOpt;
	conf.disableBAM = true;
	conf.instructionCaching = false;
	conf.printExecGraphs = opts.printGraphs;
	conf.printBlockedExecs = opts.printBlocked;
	conf.warnOnGraphSize = 1U << 30;
	conf.maxExtSize = std::numeric_limits<unsigned int>::max();
	std::vector<std::string> warnings;
	auto status = conf.validate(warnings);
	for (const auto &w : warnings)
		std::fprintf(stderr, "[dethv-dpor] warning: %s\n", w.c_str());
	if (auto *errs = std::get_if<ConfigErrorList>(&status)) {
		for (const auto &e : *errs)
			std::fprintf(stderr, "[dethv-dpor] config error: %s\n", e.c_str());
		return 2;
	}
	auto driver = GenMCDriver::create(std::make_shared<const Config>(conf));

	/* DetHV: one guest thread, never preempted */
	dethv_config_t cfg;
	dethv_config_default(&cfg);
	cfg.ram_size = opts.ramMiB * 1024 * 1024;
	cfg.capture_output = !opts.showOutput;
	cfg.enable_pmu = false;
	auto *vm = dethv_create(&cfg);
	if (!vm)
		fatal("cannot create the VM (is /dev/kvm accessible?)");

	static char *guestEnv[] = {const_cast<char *>("PATH=/usr/bin:/bin"),
				   const_cast<char *>("LANG=C"), const_cast<char *>("LC_ALL=C"),
				   const_cast<char *>("TZ=UTC"), nullptr};
	if (dethv_load_elf(vm, opts.guest.c_str(), static_cast<int>(opts.guestArgv.size()),
			   opts.guestArgv.data(), guestEnv) < 0)
		fatal("cannot load " + opts.guest);

	Explorer ex(opts, vm, driver.get());
	dethv_set_hypercall_cb(vm, Explorer::onHypercall, &ex);
	dethv_set_snapshot_on_hc(vm, true);

	/* Boot up to the runtime's snapshot point */
	dethv_run_result_t res;
	ex.startExecution();
	dethv_run(vm, &res);
	if (res.reason != DETHV_STOP_SNAPSHOT || !ex.initialised()) {
		auto why = describeStop(vm, res);
		fatal(std::format("the guest did not reach the DPOR snapshot point ({}); was it built "
				  "with dpor-cc?",
				  why ? *why : "clean exit"));
	}
	auto *snap = dethv_snapshot_take(vm);
	if (!snap)
		fatal("cannot take the snapshot");

	const auto t0 = std::chrono::steady_clock::now();
	uint64_t runs = 0, replays = 0, events = 0, maxEvents = 0, dirtyPages = 0, failedRuns = 0;
	uint64_t boundRuns = 0;
	size_t maxThreads = 1;
	std::map<std::string, uint64_t> failures, outcomes;
	std::string internal;
	bool deadlock = false;

	do {
		const bool errorReplay = driver->handleExecutionStart();
		replays += errorReplay ? 1 : 0;
		ex.startExecution();
		if (dethv_snapshot_restore(vm, snap) < 0)
			fatal("snapshot restore failed");
		if (opts.trace)
			std::fprintf(stderr, "[dethv-dpor] run %" PRIu64 "%s\n", runs + 1,
				     errorReplay ? " (replay to report an error)" : "");
		dethv_run(vm, &res);
		++runs;
		dirtyPages += res.dirty_pages;

		if (res.reason == DETHV_STOP_HYPERCALL) {
			/* ended by GenMC: complete, blocked, or error */
			if (auto dl = ex.deadlocked(); dl && !errorReplay) {
				++failedRuns;
				++failures[*dl];
				deadlock = !opts.keepGoing;
			}
		} else if (res.reason == DETHV_STOP_EXITED || res.reason == DETHV_STOP_CRASH_SEGV ||
			   res.reason == DETHV_STOP_CRASH_ILL || res.reason == DETHV_STOP_CRASH_FPE ||
			   res.reason == DETHV_STOP_CRASH_ABRT || res.reason == DETHV_STOP_CRASH_BUS ||
			   res.reason == DETHV_STOP_CRASH_TRAP) {
			auto failure = describeStop(vm, res);
			if (failure) {
				++failedRuns;
				++failures[*failure];
			}
			ex.guestTerminated(failure);
		} else {
			internal = std::format("unexpected stop: {}", dethv_stop_reason_str(res.reason));
		}
		if (internal.empty())
			internal = ex.internalError();

		events += ex.eventsThisRun();
		boundRuns += ex.boundHit();
		maxEvents = std::max(maxEvents, ex.eventsThisRun());
		maxThreads = std::max(maxThreads, ex.numThreads());

		const auto completeBefore = driver->getResult().explored;
		driver->handleExecutionEnd();
		if (opts.outcomes && driver->getResult().explored > completeBefore)
			++outcomes[stdoutOf(vm)];
		if (!internal.empty() || deadlock || (opts.maxRuns && runs >= opts.maxRuns))
			break;
	} while (!driver->done());

	const std::chrono::duration<double> secs = std::chrono::steady_clock::now() - t0;
	const auto &result = driver->getResult();

	if (!result.message.empty())
		std::printf("%s%s", result.message.c_str(), result.message.back() == '\n' ? "" : "\n");
	if (!internal.empty())
		std::printf("*** Exploration aborted: %s\n", internal.c_str());
	else if (deadlock)
		std::printf("*** Verification unsuccessful: Deadlock\n");
	else if (result.status)
		std::printf("*** Verification unsuccessful: %s\n",
			    std::format("{}", *result.status).c_str());
	else if (opts.maxRuns && runs >= opts.maxRuns)
		std::printf("*** Stopped after %" PRIu64 " runs (--max-runs); exploration incomplete\n",
			    runs);
	else if (failedRuns)
		std::printf("*** Exploration complete. %" PRIu64 " execution(s) FAILED\n", failedRuns);
	else
		std::printf("*** Verification complete. No errors were detected.\n");
	for (const auto &[msg, n] : failures)
		std::printf("    failure seen in %" PRIu64 " execution(s): %s\n", n, msg.c_str());

	std::printf("Number of complete executions explored: %u\n", result.explored);
	if (result.exploredBlocked)
		std::printf("Number of blocked executions seen: %u\n", result.exploredBlocked);
	if (boundRuns)
		std::printf("Runs stopped at the loop bound: %" PRIu64
			    " (behaviour beyond the bound was NOT explored)\n",
			    boundRuns);
	if (opts.outcomes) {
		std::printf("Outcomes (stdout of each complete execution):\n");
		for (const auto &[text, n] : outcomes) {
			std::string line = text;
			while (!line.empty() && line.back() == '\n')
				line.pop_back();
			for (size_t at = 0; (at = line.find('\n', at)) != std::string::npos; at += 3)
				line.replace(at, 1, " | ");
			std::printf("  %6" PRIu64 "x  %s\n", n, line.empty() ? "(no output)" : line.c_str());
		}
	}
	std::printf("Guest runs: %" PRIu64 " (%" PRIu64 " replayed to report an error or warning), "
		    "%" PRIu64 " events, at most %" PRIu64 " per run, %zu threads\n",
		    runs, replays, events, maxEvents, maxThreads);
	std::printf("Wall-clock time: %.3fs (%.1f us per run, %.1f pages restored per run)\n",
		    secs.count(), runs ? secs.count() * 1e6 / static_cast<double>(runs) : 0.0,
		    runs ? static_cast<double>(dirtyPages) / static_cast<double>(runs) : 0.0);

	dethv_snapshot_free(snap);
	dethv_destroy(vm);
	if (!internal.empty())
		return 2;
	return (result.status || failedRuns) ? 1 : 0;
}
