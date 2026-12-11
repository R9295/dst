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
	bool printErrorTrace = false;
	bool revisitXray = false;
	bool showOutput = false;
	bool outcomes = false;
	bool lockOpt = true;
	bool liveness = true;
	bool expectPanic = false;
	std::string expectPanicMsg;
	uint64_t maxEvents = 20000;  /* per run; more means some thread never stops */
	uint64_t maxRuns = 0;
	size_t ramMiB = 256;
	std::string guest;
	std::vector<char *> guestArgv;
};

const char *const opNames[DPOR_OP_LAST] = {
	"none",	      "load",	       "store",	       "rmw",	      "cas",
	"fence",      "na-load",       "na-store",     "alloc",	      "free",
	"create",     "join",	       "finish",       "kill",	      "assume-fail",
	"loop-begin", "spin-start",    "fai-spin-end", "lock-spin-end", "mutex-init",
	"lock",	      "trylock",       "unlock",       "mutex-destroy", "error",
	"futex-wait", "optional"};

[[noreturn]] void fatal(const std::string &msg)
{
	std::fprintf(stderr, "[dethv-dpor] fatal: %s\n", msg.c_str());
	std::exit(2);
}

class DetHVDriver : public GenMCDriver {
public:
	explicit DetHVDriver(std::shared_ptr<const Config> conf) : GenMCDriver(std::move(conf)) {}

	[[nodiscard]] auto isThreadBlocked(int tid) const -> bool
	{
		return getExec().getGraph().isThreadBlocked(tid);
	}

	[[nodiscard]] auto isBlockedAt(Event pos) const -> bool
	{
		return genmc::isa_and_present<BlockLabel>(getExec().getGraph().getEventLabel(pos));
	}

	[[nodiscard]] auto getLastThreadLabel(int tid) const -> const EventLabel *
	{
		return getExec().getGraph().getLastThreadLabel(tid);
	}

	[[nodiscard]] auto getGraph() const -> const ExecutionGraph &
	{
		return getExec().getGraph();
	}

	[[nodiscard]] auto workqueueSize() const -> size_t
	{
		return getExec().getWorkqueue().size();
	}

	/* True iff `curr` is co-after (or equal to) `prev` at `addr` in the current graph. */
	[[nodiscard]] auto isCoAfterOrEqual(SAddr addr, Event prev, Event curr) const -> bool
	{
		if (prev == curr)
			return true;
		const auto &g = getExec().getGraph();
		if (!g.containsLoc(addr))
			return true;
		for (const auto &w : g.co(addr)) {
			if (w.getPos() == prev)
				return true;  /* saw prev first -> curr is after prev */
			if (w.getPos() == curr)
				return false; /* saw curr first -> curr is before prev */
		}
		return true;
	}
};

class Explorer {
public:
	Explorer(const Options &opts, dethv_vm_t *vm) : opts_(opts), vm_(vm) {}

	void attachDriver(DetHVDriver *driver)
	{
		driver_ = driver;
		regions_.clear();
		for (uint32_t i = 0; i < initCfg_.num_regions; i++) {
			const auto &r = initCfg_.regions[i];
			if (r.size == 0)
				continue;
			auto base = driver_->allocateGlobal(ASize(r.size), 4096);
			regions_.push_back({r.start, r.size, base});
			if (opts_.trace)
				std::fprintf(stderr,
					     "[dethv-dpor] explored region %u: guest 0x%" PRIx64
					     " + 0x%" PRIx64 "\n",
					     i, r.start, r.size);
		}
	}

	[[nodiscard]] auto initFlags() const -> uint32_t { return initCfg_.flags; }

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

	void startExecution(bool errorReplay = false)
	{
		errorReplay_ = errorReplay;
		if (!errorReplay)
			lastNaErrLoc_.reset();
		threads_.clear();
		actions_.clear();
		addThread(0);
		threads_[0].state = Thread::Running;
		cur_ = 0;
		end_ = End::None;
		aborted_ = false;
		eventsThisRun_ = 0;
		boundHit_ = false;
		allocs_.clear();
		execCoMax_.clear();
	}

	/* Returns the co-maximal store to rLab's address (excluding writes whose prefix
	 * contains rLab, matching GenMC's threadReadsMaximal), or InitLabel if none exists. */
	static auto getCoMaxForRead(const ExecutionGraph &g, const ReadLabel *rLab)
		-> const EventLabel *
	{
		auto rco = g.rco(rLab->getAddr());
		auto it = std::ranges::find_if(rco, [&](const auto &sLab) {
			return !sLab.getPrefixView().contains(rLab->getPos());
		});
		return it == std::ranges::end(rco)
			       ? static_cast<const EventLabel *>(g.getInitLabel())
			       : static_cast<const EventLabel *>(&*it);
	}

	/* True iff every read in the last iteration of tid's spinloop read its co-maximal value.
	 * When `phiSpin` is true (a pre-loaded header-PHI loop where iter 1 tested a pre-loop
	 * load and reloaded at the latch before assume(false)), also require that any pre-loop
	 * load of the same address read the same store as the latch reload (otherwise iter 2
	 * would see the updated value and may exit). */
	static auto spinloopReadsMaximal(const ExecutionGraph &g, int tid, bool phiSpin) -> bool
	{
		const auto *blk = g.getLastThreadLabel(tid);
		if (!genmc::isa_and_present<SpinloopBlockLabel>(blk))
			return false;
		const auto *lastLab = g.po_imm_pred(blk);
		if (!lastLab)
			return false;
		bool sawRead = false;
		int spinStartIdx = -1;
		std::vector<const ReadLabel *> iterReads;
		for (int j = lastLab->getIndex(); j > 0; --j) {
			const auto *lab = g.getEventLabel(Event(tid, j));
			if (genmc::isa<SpinStartLabel>(lab)) {
				spinStartIdx = j;
				break;
			}
			if (genmc::isa<LoopBeginLabel>(lab))
				return false;
			if (const auto *rLab = genmc::dyn_cast<ReadLabel>(lab)) {
				sawRead = true;
				if (const auto *cLab = genmc::dyn_cast<CasReadLabel>(rLab);
				    cLab && cLab->failsSpuriously())
					return false; /* spurious weak-CAS failure is not a liveness bug */
				if (rLab->getRf() != getCoMaxForRead(g, rLab))
					return false;
				iterReads.push_back(rLab);
			}
		}
		if (spinStartIdx < 0 && !sawRead)
			return false;
		if (phiSpin && spinStartIdx > 0) {
			for (const auto *rLab : iterReads) {
				for (int j = spinStartIdx - 1; j > 0; --j) {
					const auto *prev = g.getEventLabel(Event(tid, j));
					if (const auto *pw = genmc::dyn_cast<WriteLabel>(prev);
					    pw && pw->getAddr() == rLab->getAddr())
						break;
					if (const auto *pr = genmc::dyn_cast<ReadLabel>(prev);
					    pr && pr->getAddr() == rLab->getAddr()) {
						if (pr->getRf() != rLab->getRf())
							return false;
						break;
					}
				}
			}
		}
		return true;
	}

	/* Inspect the completed blocked execution graph for a genuine deadlock or
	 * non-terminating spinloop. Must be called only for non-moot blocked executions
	 * (after handleExecutionEnd() incremented exploredBlocked). */
	[[nodiscard]] auto deadlocked() const -> std::optional<std::string>
	{
		if (end_ != End::Blocked || aborted_ || !driver_)
			return std::nullopt;
		if (boundHit_)
			return std::nullopt;

		const auto &g = driver_->getGraph();
		std::optional<std::string> finding;
		std::optional<std::string> joinFinding;

		auto locSuffix = [&](int tid) -> std::string {
			if (std::cmp_greater_equal(tid, threads_.size()))
				return "";
			uint32_t id = threads_[tid].lastLoc;
			if (id == 0 || id > locs_.size())
				return "";
			const auto &d = locs_[id - 1];
			return d.file.empty() ? "" : std::format(" (at {}:{})", d.file, d.line);
		};

		for (int i = 0; i < g.getNumThreads(); i++) {
			const auto *last = g.getLastThreadLabel(i);
			if (!last || genmc::isa<ThreadFinishLabel>(last))
				continue;

			/* A thread stopped at the loop bound, crashed under --keep-going,
			 * already errored, or pruned by a ZNE/helper optimization may be what
			 * other threads wait for: treat the execution as a pruned branch. */
			if (genmc::isa<ThreadKillLabel>(last) ||
			    genmc::isa<ErrorBlockLabel>(last) ||
			    genmc::isa<FaiZNEBlockLabel>(last) ||
			    genmc::isa<LockZNEBlockLabel>(last) ||
			    genmc::isa<HelpedCASBlockLabel>(last) ||
			    genmc::isa<ConfirmationBlockLabel>(last))
				return std::nullopt;

			if (genmc::isa<ReadOptBlockLabel>(last)) {
				if (!finding)
					finding = std::format(
						"deadlock: thread {} waits forever for a lock{}", i,
						locSuffix(i));
				continue;
			}

			if (const auto *jBlk = genmc::dyn_cast<JoinBlockLabel>(last)) {
				if (!joinFinding)
					joinFinding = std::format(
						"deadlock: thread {} waits forever to join thread {}{}",
						i, jBlk->getChildId(), locSuffix(i));
				continue;
			}

			if (genmc::isa<UserBlockLabel>(last)) {
				const auto *pred = g.po_imm_pred(last);
				auto bk = std::cmp_less(i, threads_.size()) ? threads_[i].blockKind
									    : BlockKind::User;
				if (genmc::isa_and_present<LockCasReadLabel>(pred))
					bk = BlockKind::MutexLock;
				if (bk != BlockKind::MutexLock && bk != BlockKind::FutexWait)
					return std::nullopt; /* genuine user __VERIFIER_assume */
				const auto *rLab = genmc::dyn_cast_if_present<ReadLabel>(pred);
				if (!rLab || rLab->getRf() != getCoMaxForRead(g, rLab))
					return std::nullopt; /* stale read; a later write occurred */
				if (!finding) {
					finding = bk == BlockKind::MutexLock
							  ? std::format("deadlock: thread {} waits "
									"forever for a lock{}",
									i, locSuffix(i))
							  : std::format("deadlock: thread {} waits "
									"forever on a futex{}",
									i, locSuffix(i));
				}
				continue;
			}

			if (genmc::isa<SpinloopBlockLabel>(last)) {
				const auto *pred = g.po_imm_pred(last);
				if (const auto *lLab =
					    genmc::dyn_cast_if_present<LockCasReadLabel>(pred)) {
					if (lLab->getRf() != getCoMaxForRead(g, lLab))
						return std::nullopt;
					if (!finding)
						finding = std::format(
							"deadlock: thread {} waits forever for a lock{}",
							i, locSuffix(i));
					continue;
				}
				const bool phiSpin =
					std::cmp_less(i, threads_.size()) &&
					threads_[i].blockKind == BlockKind::PhiSpinloop;
				if (!opts_.liveness || !spinloopReadsMaximal(g, i, phiSpin))
					return std::nullopt;
				if (!finding)
					finding = std::format(
						"non-terminating spinloop: thread {} spins forever{}",
						i, locSuffix(i));
				continue;
			}

			if (genmc::isa<BarrierBlockLabel>(last)) {
				if (!finding)
					finding = std::format(
						"deadlock: thread {} waits forever at a barrier{}", i,
						locSuffix(i));
				continue;
			}
			return std::nullopt;
		}
		return finding ? finding : joinFinding;
	}

	[[nodiscard]] auto initialised() const -> bool { return inited_; }
	[[nodiscard]] auto end() const -> End { return end_; }
	[[nodiscard]] auto internalError() const -> const std::string & { return internalError_; }
	[[nodiscard]] auto eventsThisRun() const -> uint64_t { return eventsThisRun_; }
	[[nodiscard]] auto boundHit() const -> bool { return boundHit_; }
	[[nodiscard]] auto currentThread() const -> int { return cur_; }
	[[nodiscard]] auto numThreads() const -> size_t { return threads_.size(); }

	void printRevisitXray() const
	{
		if (xray_.empty())
			return;
		struct Row {
			uint64_t key;
			uint64_t branches;
			uint64_t events;
			uint32_t loc;
			unsigned op;
			uint64_t sampleAddr;
		};
		std::vector<Row> rows;
		rows.reserve(xray_.size());
		for (const auto &[k, st] : xray_)
			rows.push_back({k, st.branches, st.events, static_cast<uint32_t>(k >> 8),
					static_cast<unsigned>(k & 0xff), st.sampleAddr});
		std::ranges::sort(rows, [](const Row &a, const Row &b) {
			if (a.branches != b.branches)
				return a.branches > b.branches;
			return a.events > b.events;
		});
		std::printf("Revisit hotspots (top 20 by spawned branches):\n");
		const size_t limit = std::min<size_t>(rows.size(), 20);
		for (size_t i = 0; i < limit; i++) {
			const auto &r = rows[i];
			if (r.branches == 0 && i >= 10)
				break;
			std::string where;
			if (r.loc > 0 && r.loc <= locs_.size()) {
				const auto &d = locs_[r.loc - 1];
				where = d.functionName.empty()
						? std::format("{}:{}", d.file, d.line)
						: std::format("{}:{} ({})", d.file, d.line, d.functionName);
			} else if (r.sampleAddr) {
				where = std::format("<no-dbg> addr=0x{:x}", r.sampleAddr);
			} else {
				where = "<no-dbg>";
			}
			std::printf("  %8" PRIu64 " branches (%8" PRIu64 " events)  %-12s %s\n",
				    r.branches, r.events,
				    r.op < DPOR_OP_LAST ? opNames[r.op] : "?", where.c_str());
		}
	}

	/* The guest stopped on its own (exit, crash) while thread cur_ was running */
	void guestTerminated(const std::optional<std::string> &failure)
	{
		if (failure) {
			if (!opts_.keepGoing) {
				const auto *dbg = std::cmp_less(cur_, threads_.size())
							  ? dbgForId(threads_[cur_].lastLoc)
							  : nullptr;
				auto r = driver_->handleError(dbg, pos(cur_), *failure);
				advance(cur_, r.count);
				return;
			}
			auto r = driver_->handleThreadKill(nullptr, pos(cur_));
			advance(cur_, r.count);
			threads_[cur_].state = Thread::Finished;
			return;
		}
		auto r = driver_->handleThreadFinish(nullptr, pos(cur_), SVal(0));
		advance(cur_, r.count);
		threads_[cur_].state = Thread::Finished;
	}

private:
	enum class BlockKind { None, User, MutexLock, FutexWait, Spinloop, PhiSpinloop, FaiZNE, LockZNE };
	struct Thread {
		enum State { Unstarted, Running, Parked, Finished, Blocked } state = Unstarted;
		uint64_t desc = 0, a = 0, b = 0, c = 0; /* next action, valid while Parked */
		BlockKind blockKind = BlockKind::None;
		bool canUnblock = false; /* Blocked at FaiZNEBlock; GenMC may unblock later */
		uint32_t lastLoc = 0;	 /* most recent non-zero source loc_id for this thread */
	};
	struct Region {
		uint64_t start, size;
		SAddr base;
	};
	struct DynAlloc {
		uint64_t start, size;
		SAddr base;
		bool isHeap;
	};
	struct CoEntry {
		uint64_t size;
		Event pos;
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

	auto toSAddr(uint64_t addr, uint64_t size, bool *oob = nullptr) const -> std::optional<SAddr>
	{
		if (oob)
			*oob = false;
		/* Check dynamic allocations first (covers both arena and dynamic anonymous mmap) */
		if (!allocs_.empty()) {
			auto it = allocs_.upper_bound(addr);
			if (it != allocs_.begin()) {
				--it;
				const auto &a = it->second;
				if (addr >= a.start && addr - a.start <= a.size &&
				    size <= a.size - (addr - a.start))
					return a.base + ASize(addr - a.start);
			}
		}
		if (arenaSize_ > 0 && addr >= arenaStart_ && addr - arenaStart_ < arenaSize_) {
			if (oob)
				*oob = true;
			return std::nullopt;
		}
		for (const auto &r : regions_)
			if (addr >= r.start && addr - r.start <= r.size &&
			    size <= r.size - (addr - r.start))
				return r.base + ASize(addr - r.start);
		return std::nullopt;
	}

	static auto maskOf(unsigned size) -> uint64_t
	{
		return size >= 8 ? ~0ULL : ((1ULL << (size * 8)) - 1);
	}

	static auto ordOf(uint64_t desc) -> MemOrdering
	{
		auto ord = DPOR_DESC_ORD(desc);
		return static_cast<MemOrdering>(ord);
	}

	static auto kindOf(uint64_t desc) -> ActionKind
	{
		switch (DPOR_DESC_OP(desc)) {
		case DPOR_OP_LOAD:
			return DPOR_DESC_ORD(desc) == DPOR_ORD_PLAIN ? ActionKind::NonLoad
								     : ActionKind::Load;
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

	auto readGuestCString(uint64_t va, std::unordered_map<uint64_t, std::string> &cache)
		-> std::string
	{
		if (va == 0)
			return "";
		if (auto it = cache.find(va); it != cache.end())
			return it->second;
		std::string s;
		char buf[128];
		for (size_t off = 0; off < 1024;) {
			size_t n = std::min(sizeof(buf), 1024 - off);
			if (dethv_read_virt(vm_, va + off, buf, n) != 0)
				break;
			const auto *nul = static_cast<const char *>(std::memchr(buf, '\0', n));
			if (nul) {
				s.append(buf, static_cast<size_t>(nul - buf));
				break;
			}
			s.append(buf, n);
			off += n;
		}
		cache.emplace(va, s);
		return s;
	}

	auto dbgForId(uint32_t id) const -> const GenMCDriver::EventDbgInfo *
	{
		if (!errorReplay_ || id == 0 || id > locs_.size())
			return nullptr;
		return &locs_[id - 1];
	}

	auto dbgFor(uint64_t desc) const -> const GenMCDriver::EventDbgInfo *
	{
		return dbgForId(DPOR_DESC_LOC(desc));
	}

	auto dbgForNa(int tid) const -> const GenMCDriver::EventDbgInfo *
	{
		if (!errorReplay_ || !lastNaErrLoc_)
			return nullptr;
		if (pos(tid).next() != lastNaErrLoc_->first)
			return nullptr;
		return dbgForId(lastNaErrLoc_->second);
	}

	auto onInit(uint64_t ptr, uint64_t len) -> uint64_t
	{
		struct dpor_init init;
		if (inited_ || len != sizeof(init) || dethv_read_virt(vm_, ptr, &init, sizeof(init)) != 0)
			return static_cast<uint64_t>(-EINVAL);
		if (init.version != DPOR_ABI_VERSION || init.max_threads != DPOR_MAX_THREADS ||
		    init.num_regions > DPOR_MAX_REGIONS)
			return static_cast<uint64_t>(-EINVAL);

		initCfg_ = init;
		slotsVa_ = init.slots;
		arenaStart_ = init.arena_start;
		arenaSize_ = init.arena_size;
		locs_.clear();
		if (init.locs && init.num_locs > 0 && init.num_locs <= 1000000U) {
			std::vector<struct dpor_loc> raw(init.num_locs);
			if (dethv_read_virt(vm_, init.locs, raw.data(),
					    raw.size() * sizeof(struct dpor_loc)) == 0) {
				std::unordered_map<uint64_t, std::string> strCache;
				locs_.reserve(raw.size());
				for (const auto &entry : raw) {
					GenMCDriver::EventDbgInfo info;
					info.file = readGuestCString(entry.file, strCache);
					info.functionName = readGuestCString(entry.func, strCache);
					info.line = static_cast<int>(entry.line);
					locs_.push_back(std::move(info));
				}
			}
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
		t.blockKind = BlockKind::None;
		t.canUnblock = false;
		t.desc = desc;
		t.a = a;
		t.b = b;
		t.c = c;
		if (uint32_t loc = DPOR_DESC_LOC(desc))
			t.lastLoc = loc;
		actions_[cur_].kind = kindOf(desc);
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
			if (std::cmp_less(tid, threads_.size()) &&
			    threads_[tid].state == Thread::Blocked && threads_[tid].canUnblock) {
				/* GenMC unblocked a FaiZNEBlock thread via checkReconsiderFaiSpinloop;
				 * its hypercall already completed, so resume the fiber directly. */
				threads_[tid].state = Thread::Running;
				threads_[tid].blockKind = BlockKind::None;
				threads_[tid].canUnblock = false;
				cur_ = tid;
				return static_cast<uint64_t>(tid);
			}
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

	void clearExecCoMax(SAddr addr, ASize size)
	{
		const SAddr end = addr + size;
		for (auto it = execCoMax_.begin(); it != execCoMax_.end();) {
			const SAddr eStart = it->first;
			const SAddr eEnd = eStart + ASize(it->second.size);
			if (eStart < end && addr < eEnd)
				it = execCoMax_.erase(it);
			else
				++it;
		}
	}

	/* Explored stores also land in guest memory, for uninstrumented code / plain loads,
	 * unless a coherence-later write at this address has already executed in this run. */
	void storeCoherent(SAddr saddr, Event wpos, uint64_t addr, unsigned size, uint64_t val)
	{
		auto it = execCoMax_.find(saddr);
		if (it != execCoMax_.end() && !driver_->isCoAfterOrEqual(saddr, it->second.pos, wpos))
			return;
		execCoMax_[saddr] = {size, wpos};
		store(addr, size, val);
	}

	void store(uint64_t addr, unsigned size, uint64_t val)
	{
		if (dethv_write_virt(vm_, addr, &val, size) != 0)
			fail("cannot write guest memory");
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

	auto lockAnnotation(ASize asize) const -> std::optional<Annotation>
	{
		if (!opts_.lockOpt)
			return std::nullopt;
		/* "the lock read is useful only if it does not see the lock taken", as GenMC's
		 * own frontend annotates mutex acquisitions (enables in-place revisiting) */
		return Annotation{AssumeType::Spinloop,
				  Annotation::ExprVP(
					  NeExpr<ModuleVarID>::create(
						  RegisterExpr<ModuleVarID>::create(asize.getBits(), 1U),
						  ConcreteExpr<ModuleVarID>::create(asize.getBits(),
										    SVal(1)))
						  .release())};
	}

	/*
	 * A read that only returns once the location no longer holds `expected` (a futex
	 * wait). Do NOT attach an IPR annotation here: futex words legitimately experience
	 * concurrent writes (WW-races), which GenMC's IPR treats as a hard VE_WWRace error.
	 * Instead, read normally and block via handleAssume(User) if the value still matches;
	 * GenMC revisits the read when another thread writes a different value, and
	 * deadlocked() distinguishes stale reads from genuine deadlocks via co-maximality.
	 */
	auto performWaitingRead(int tid, SAddr addr, ASize asize, MemOrdering ord, uint64_t mem,
				uint64_t expected, bool timed, const GenMCDriver::EventDbgInfo *dbg,
				Outcome &out) -> std::optional<uint64_t>
	{
		auto &t = threads_[tid];
		const auto mask = maskOf(asize.get());
		const EventDeps noDeps{};
		auto r = driver_->handleRead(dbg, pos(tid), SVal(mem), ord, addr, asize, nullptr,
					     std::nullopt, noDeps);
		const auto *v = unpack(tid, r, out);
		if (!v)
			return std::nullopt;
		if ((v->get() & mask) == (expected & mask)) {
			auto b = driver_->handleAssume(dbg, pos(tid), AssumeType::User);
			if (unpack(tid, b, out)) {
				t.state = Thread::Blocked;
				t.blockKind = timed ? BlockKind::User : BlockKind::FutexWait;
				out = Outcome::Gone;
			}
			return std::nullopt;
		}
		return v->get() & mask;
	}

	auto perform(int tid) -> Outcome
	{
		if (!opts_.revisitXray || errorReplay_)
			return performOp(tid);
		const auto desc = threads_[tid].desc;
		const auto addr = threads_[tid].a;
		const size_t wqBefore = driver_->workqueueSize();
		const auto out = performOp(tid);
		const size_t wqAfter = driver_->workqueueSize();
		const uint64_t key = (static_cast<uint64_t>(DPOR_DESC_LOC(desc)) << 8) |
				     static_cast<uint64_t>(DPOR_DESC_OP(desc));
		auto &st = xray_[key];
		++st.events;
		if (wqAfter > wqBefore)
			st.branches += (wqAfter - wqBefore);
		if (st.sampleAddr == 0 && addr != 0)
			st.sampleAddr = addr;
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
			bool oob = false;
			addr = toSAddr(t.a, size, &oob);
			if (oob) {
				auto r = driver_->handleError(
					dbgFor(t.desc), pos(tid),
					std::format("Out-of-bounds memory access at 0x{:x} (size {})",
						    t.a, size));
				unpack(tid, r, out);
				return Outcome::Abort;
			}
			if (!addr || !readGuest(t.a, size, &mem))
				return fail(std::format("access outside the explored memory: 0x{:x}", t.a));
		}
		const auto asize = ASize(size);
		const auto ord = ordOf(t.desc);
		const auto *dbg = dbgFor(t.desc);

		switch (op) {
		case DPOR_OP_LOAD: {
			if (ord == MemOrdering::NotAtomic) {
				const Event errPos = pos(tid).next();
				auto r = driver_->handleNALoad(dbgForNa(tid), pos(tid), *addr,
							       asize, noDeps);
				if (!unpack(tid, r, out)) {
					if (!errorReplay_ && out == Outcome::Abort)
						lastNaErrLoc_ = {errPos, DPOR_DESC_LOC(t.desc)};
					return out;
				}
				deliver(tid, mem & maskOf(size));
				return Outcome::Resume;
			}
			auto r = driver_->handleRead(dbg, pos(tid), SVal(mem), ord, *addr, asize,
						     nullptr, std::nullopt, noDeps);
			const auto *v = unpack(tid, r, out);
			if (!v)
				return out;
			const uint64_t val = v->get() & maskOf(size);
			deliver(tid, val);
			return Outcome::Resume;
		}
		case DPOR_OP_STORE: {
			if (ord == MemOrdering::NotAtomic) {
				const Event errPos = pos(tid).next();
				auto r = driver_->handleNAStore(dbgForNa(tid), pos(tid), *addr,
								asize, noDeps);
				if (!unpack(tid, r, out)) {
					if (!errorReplay_ && out == Outcome::Abort)
						lastNaErrLoc_ = {errPos, DPOR_DESC_LOC(t.desc)};
					return out;
				}
				clearExecCoMax(*addr, asize);
				store(t.a, size, t.b);
				return Outcome::Resume;
			}
			auto r = driver_->handleWrite(dbg, pos(tid), SVal(mem), ord, *addr, asize,
						      SVal(t.b), WriteAttr::None, noDeps);
			const auto *wasMax = unpack(tid, r, out);
			if (!wasMax)
				return out;
			storeCoherent(*addr, pos(tid), t.a, size, t.b);
			return Outcome::Resume;
		}
		case DPOR_OP_RMW: {
			const auto binop = static_cast<RMWBinOp>(DPOR_DESC_AUX(t.desc));
			auto r = driver_->handleFaiRead(dbg, pos(tid), SVal(mem), ord, *addr, asize,
							binop, SVal(t.b), WriteAttr::None, nullptr,
							std::nullopt, noDeps, noDeps);
			const auto *v = unpack(tid, r, out);
			if (!v)
				return out;
			const auto old = *v;
			const auto newVal = executeRMWBinOp(old, SVal(t.b), asize, binop);
			auto w = driver_->handleFaiWrite(dbg, pos(tid), SVal(mem), ord, *addr, asize,
							 newVal, WriteAttr::None, noDeps);
			const auto *wasMax = unpack(tid, w, out);
			if (!wasMax)
				return Outcome::Abort;
			storeCoherent(*addr, pos(tid), t.a, size, newVal.get());
			deliver(tid, old.get() & maskOf(size));
			return Outcome::Resume;
		}
		case DPOR_OP_CAS: {
			const auto failOrd = DPOR_DESC_AUX(t.desc) == DPOR_ORD_PLAIN
						     ? MemOrdering::Relaxed
						     : static_cast<MemOrdering>(DPOR_DESC_AUX(t.desc));
			const bool weak = DPOR_DESC_AUX2(t.desc) != 0;
			auto r = driver_->handleCasRead(dbg, pos(tid), SVal(mem), ord, failOrd, *addr,
							asize, SVal(t.b), SVal(t.c), WriteAttr::None, weak,
							nullptr, std::nullopt, noDeps, noDeps);
			const auto *v = unpack(tid, r, out);
			if (!v)
				return out;
			const auto res = *v;
			if (res.success) {
				auto w = driver_->handleCasWrite(dbg, pos(tid), SVal(mem), ord, *addr,
								 asize, SVal(t.c), WriteAttr::None, noDeps);
				const auto *wasMax = unpack(tid, w, out);
				if (!wasMax)
					return Outcome::Abort;
				storeCoherent(*addr, pos(tid), t.a, size, t.c);
			}
			deliver(tid, res.val.get() & maskOf(size), res.success ? 1 : 0);
			return Outcome::Resume;
		}
		case DPOR_OP_FENCE: {
			auto r = driver_->handleFence(dbg, pos(tid), ord, noDeps);
			return unpack(tid, r, out) ? Outcome::Resume : out;
		}
		case DPOR_OP_NA_LOAD:
		case DPOR_OP_NA_STORE: {
			if (t.b == 0)
				return Outcome::Resume;
			bool oob = false;
			auto naAddr = toSAddr(t.a, t.b, &oob);
			if (oob) {
				auto r = driver_->handleError(
					dbg, pos(tid),
					std::format("Out-of-bounds memory access at 0x{:x} (size {})",
						    t.a, t.b));
				unpack(tid, r, out);
				return Outcome::Abort;
			}
			if (!naAddr)
				return fail(std::format("access outside the explored memory: 0x{:x}", t.a));
			const Event errPos = pos(tid).next();
			if (op == DPOR_OP_NA_LOAD) {
				auto r = driver_->handleNALoad(dbgForNa(tid), pos(tid), *naAddr,
							       ASize(t.b), noDeps);
				if (!unpack(tid, r, out)) {
					if (!errorReplay_ && out == Outcome::Abort)
						lastNaErrLoc_ = {errPos, DPOR_DESC_LOC(t.desc)};
					return out;
				}
				return Outcome::Resume;
			}
			auto r = driver_->handleNAStore(dbgForNa(tid), pos(tid), *naAddr, ASize(t.b),
							noDeps);
			if (!unpack(tid, r, out)) {
				if (!errorReplay_ && out == Outcome::Abort)
					lastNaErrLoc_ = {errPos, DPOR_DESC_LOC(t.desc)};
				return out;
			}
			clearExecCoMax(*naAddr, ASize(t.b));
			return Outcome::Resume;
		}
		case DPOR_OP_ALLOC: {
			const unsigned flags = DPOR_DESC_AUX(t.desc);
			const bool isHeap = (flags & DPOR_ALLOC_HEAP) != 0;
			const auto sdur = isHeap ? StorageDuration::SD_Heap
						 : StorageDuration::SD_Automatic;
			const uint64_t sz = t.b ? t.b : 1;
			const uint64_t align = (t.c && (t.c & (t.c - 1)) == 0) ? t.c : 16;
			auto r = driver_->handleMalloc(dbg, pos(tid), ASize(sz), align, sdur,
						       StorageType::ST_Volatile, AddressSpace::AS_User,
						       nullptr, "", noDeps);
			const auto *sv = unpack(tid, r, out);
			if (!sv)
				return out;
			const SAddr base(sv->get());
			allocs_[t.a] = {t.a, sz, base, isHeap};
			if ((flags & DPOR_ALLOC_ZERO) != 0) {
				auto zr = driver_->handleNAStore(nullptr, pos(tid), base, ASize(sz),
								 noDeps);
				if (!unpack(tid, zr, out))
					return out;
			}
			return Outcome::Resume;
		}
		case DPOR_OP_FREE: {
			if (t.a == 0)
				return Outcome::Resume;
			auto it = allocs_.find(t.a);
			if (it == allocs_.end() || !it->second.isHeap) {
				auto r = driver_->handleError(
					dbg, pos(tid),
					std::format("free() of invalid or non-heap pointer 0x{:x}",
						    t.a));
				unpack(tid, r, out);
				return Outcome::Abort;
			}
			auto r = driver_->handleFree(dbg, pos(tid), it->second.base, noDeps);
			return unpack(tid, r, out) ? Outcome::Resume : out;
		}
		case DPOR_OP_THREAD_CREATE: {
			ThreadInfo info(-1, tid, static_cast<unsigned>(t.a), SVal(t.b),
					std::format("thread@0x{:x}", t.a));
			auto r = driver_->handleThreadCreate(dbg, pos(tid), info, noDeps);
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
			auto r = driver_->handleThreadJoin(dbg, pos(tid), static_cast<int>(t.a), noDeps);
			const auto *v = unpack(tid, r, out);
			if (!v)
				return out;
			deliver(tid, v->get());
			return Outcome::Resume;
		}
		case DPOR_OP_THREAD_FINISH: {
			auto r = driver_->handleThreadFinish(dbg, pos(tid), SVal(t.a));
			if (!unpack(tid, r, out))
				return out;
			t.state = Thread::Finished;
			return Outcome::Gone;
		}
		case DPOR_OP_THREAD_KILL: {
			boundHit_ = true; /* the only source of kills is the loop bound */
			auto r = driver_->handleThreadKill(dbg, pos(tid));
			if (!unpack(tid, r, out))
				return out;
			t.state = Thread::Finished;
			return Outcome::Gone;
		}
		case DPOR_OP_ASSUME_FAIL: {
			const bool phiSpin = (t.a == 3);
			const auto atype = phiSpin ? AssumeType::Spinloop
						   : static_cast<AssumeType>(t.a);
			auto r = driver_->handleAssume(dbg, pos(tid), atype);
			if (!unpack(tid, r, out))
				return out;
			t.state = Thread::Blocked; /* for the rest of this execution */
			t.blockKind = phiSpin			       ? BlockKind::PhiSpinloop
				      : atype == AssumeType::Spinloop ? BlockKind::Spinloop
								      : BlockKind::User;
			return Outcome::Gone;
		}
		case DPOR_OP_LOOP_BEGIN: {
			auto r = driver_->handleLoopBegin(dbg, pos(tid));
			return unpack(tid, r, out) ? Outcome::Resume : out;
		}
		case DPOR_OP_SPIN_START: {
			auto r = driver_->handleSpinStart(dbg, pos(tid));
			if (!unpack(tid, r, out))
				return out;
			if (driver_->isBlockedAt(pos(tid))) {
				t.state = Thread::Blocked;
				t.blockKind = BlockKind::Spinloop;
				return Outcome::Gone;
			}
			return Outcome::Resume;
		}
		case DPOR_OP_FAI_ZNE_SPIN_END: {
			auto r = driver_->handleFaiZNESpinEnd(dbg, pos(tid));
			if (!unpack(tid, r, out))
				return out;
			if (driver_->isBlockedAt(pos(tid))) {
				t.state = Thread::Blocked;
				t.blockKind = BlockKind::FaiZNE;
				t.canUnblock = true;
				return Outcome::Gone;
			}
			return Outcome::Resume;
		}
		case DPOR_OP_LOCK_ZNE_SPIN_END: {
			auto r = driver_->handleLockZNESpinEnd(dbg, pos(tid));
			if (!unpack(tid, r, out))
				return out;
			if (driver_->isBlockedAt(pos(tid))) {
				t.state = Thread::Blocked;
				t.blockKind = BlockKind::LockZNE;
				return Outcome::Gone;
			}
			return Outcome::Resume;
		}
		case DPOR_OP_MUTEX_INIT:
		case DPOR_OP_MUTEX_DESTROY: {
			/* As in GenMC's frontend: a plain write of 0 (init) or -1 (destroy) */
			auto r = driver_->handleNAStore(dbgForNa(tid), pos(tid), *addr, asize, noDeps);
			if (!unpack(tid, r, out))
				return out;
			uint32_t v = op == DPOR_OP_MUTEX_INIT ? 0U : ~0U;
			clearExecCoMax(*addr, asize);
			store(t.a, size, v);
			deliver(tid, 0);
			return Outcome::Resume;
		}
		case DPOR_OP_MUTEX_LOCK: {
			auto r = driver_->handleLockCasRead(dbg, pos(tid), SVal(mem), *addr, asize,
							    lockAnnotation(asize), noDeps);
			const auto *v = unpack(tid, r, out);
			if (!v)
				return out;
			if (v->get() != 0) {
				/* Taken, and GenMC did not block the read itself (e.g. --no-lock-opt) */
				auto b = driver_->handleAssume(dbg, pos(tid), AssumeType::User);
				if (!unpack(tid, b, out))
					return out;
				t.state = Thread::Blocked;
				t.blockKind = BlockKind::MutexLock;
				return Outcome::Gone;
			}
			auto w = driver_->handleLockCasWrite(dbg, pos(tid), *addr, asize, noDeps);
			const auto *wasMax = unpack(tid, w, out);
			if (!wasMax)
				return Outcome::Abort;
			storeCoherent(*addr, pos(tid), t.a, size, 1);
			deliver(tid, 0);
			return Outcome::Resume;
		}
		case DPOR_OP_MUTEX_TRYLOCK: {
			auto r = driver_->handleTrylockCasRead(dbg, pos(tid), SVal(mem), *addr, asize,
							       std::nullopt, noDeps);
			const auto *v = unpack(tid, r, out);
			if (!v)
				return out;
			const bool acquired = v->get() == 0;
			if (acquired) {
				auto w = driver_->handleTrylockCasWrite(dbg, pos(tid), *addr, asize,
									noDeps);
				const auto *wasMax = unpack(tid, w, out);
				if (!wasMax)
					return Outcome::Abort;
				storeCoherent(*addr, pos(tid), t.a, size, 1);
			}
			deliver(tid, acquired ? 0 : 1);
			return Outcome::Resume;
		}
		case DPOR_OP_MUTEX_UNLOCK: {
			auto r = driver_->handleUnlockWrite(dbg, pos(tid), SVal(mem),
							    MemOrdering::Release, *addr, asize, SVal(0),
							    WriteAttr::None, noDeps);
			const auto *wasMax = unpack(tid, r, out);
			if (!wasMax)
				return out;
			storeCoherent(*addr, pos(tid), t.a, size, 0);
			deliver(tid, 0);
			return Outcome::Resume;
		}
		case DPOR_OP_FUTEX_WAIT: {
			const bool timed = (DPOR_DESC_AUX(t.desc) & DPOR_FUTEX_TIMED) != 0;
			if (!performWaitingRead(tid, *addr, asize, ord, mem, t.b, timed, dbg, out))
				return out;
			deliver(tid, 0);
			return Outcome::Resume;
		}
		case DPOR_OP_OPTIONAL: {
			auto r = driver_->handleOptional(dbg, pos(tid));
			const auto *expanded = unpack(tid, r, out);
			if (!expanded)
				return out;
			deliver(tid, *expanded ? 1 : 0);
			return Outcome::Resume;
		}
		case DPOR_OP_ERROR: {
			std::string msg(t.b < 1024 ? t.b : 1024, '\0');
			if (!msg.empty() && dethv_read_virt(vm_, t.a, msg.data(), msg.size()) != 0)
				msg = "(unreadable message)";
			auto r = driver_->handleError(dbg, pos(tid), msg);
			unpack(tid, r, out);
			return Outcome::Abort;
		}
		default:
			return fail(std::format("unhandled operation {}", op));
		}
	}

	const Options &opts_;
	dethv_vm_t *vm_;
	DetHVDriver *driver_ = nullptr;

	bool inited_ = false;
	struct dpor_init initCfg_{};
	uint64_t slotsVa_ = 0;
	uint64_t arenaStart_ = 0, arenaSize_ = 0;
	std::vector<Region> regions_;
	std::map<uint64_t, DynAlloc> allocs_;
	std::vector<GenMCDriver::EventDbgInfo> locs_;

	bool errorReplay_ = false;
	std::optional<std::pair<Event, uint32_t>> lastNaErrLoc_;
	std::vector<Thread> threads_;
	std::vector<Action> actions_; /* GenMC's view: next action kind + last event, per thread */
	int cur_ = 0;
	End end_ = End::None;
	bool aborted_ = false;
	uint64_t eventsThisRun_ = 0;
	bool boundHit_ = false; /* a thread was stopped at the loop bound in this run */
	std::string internalError_;
	struct XrayStat {
		uint64_t events = 0;
		uint64_t branches = 0;
		uint64_t sampleAddr = 0;
	};
	std::unordered_map<SAddr, CoEntry> execCoMax_; /* co-latest write executed so far per loc */
	std::unordered_map<uint64_t, XrayStat> xray_;  /* (loc_id << 8 | op) -> revisit stats */
};

void usage(const char *argv0)
{
	std::fprintf(stderr,
		     "Usage: %s [options] <instrumented-elf> [guest args...]\n"
		     "  --model <sc|tso|ra|rc11>  Memory model to explore under (default: sc)\n"
		     "  --keep-going              Do not stop at the first failing execution\n"
		     "  --print-graphs            Print the execution graph of every complete execution\n"
		     "  --print-blocked           Print the graphs of blocked executions as well\n"
		     "  --print-error-trace       Print causal source trace on error\n"
		     "  --revisit-xray            Print top source locations by spawned exploration branches\n"
		     "  --print-outcomes          Histogram of the program's stdout over all complete executions\n"
		     "  --show-output             Pass the guest's stdout/stderr through\n"
		     "  --trace                   Log every event as it is added to the graph\n"
		     "  --max-runs <N>            Stop after N guest runs\n"
		     "  --max-events <N>          Give up when one run issues more than N events (default 20000)\n"
		     "  --no-lock-opt             Do not annotate lock acquisitions (more blocked runs)\n"
		     "  --no-liveness             Do not report non-terminating spinloops\n"
		     "  --expect-panic            Treat Rust panic (SIGABRT) as expected (for #[should_panic])\n"
		     "  --expect-panic-msg <str>  Require panic stderr to contain <str> (implies --expect-panic)\n"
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
		} else if (a == "--print-error-trace") {
			o.printErrorTrace = true;
		} else if (a == "--revisit-xray") {
			o.revisitXray = true;
		} else if (a == "--show-output") {
			o.showOutput = true;
		} else if (a == "--print-outcomes") {
			o.outcomes = true;
		} else if (a == "--trace") {
			o.trace = true;
		} else if (a == "--no-lock-opt") {
			o.lockOpt = false;
		} else if (a == "--no-liveness") {
			o.liveness = false;
		} else if (a == "--expect-panic") {
			o.expectPanic = true;
		} else if (a == "--expect-panic-msg" && i + 1 < argc) {
			o.expectPanic = true;
			o.expectPanicMsg = argv[++i];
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

/* Why the guest stopped by itself; nullopt for a clean exit (or expected Rust panic) */
auto describeStop(dethv_vm_t *vm, const dethv_run_result_t &res, const Options &opts)
	-> std::optional<std::string>
{
	if (res.reason == DETHV_STOP_EXITED && res.exit_code == 0)
		return std::nullopt;

	auto err = stderrOf(vm);
	if (opts.expectPanic && res.reason == DETHV_STOP_CRASH_ABRT &&
	    err.find("panicked at") != std::string::npos) {
		if (opts.expectPanicMsg.empty() || err.find(opts.expectPanicMsg) != std::string::npos)
			return std::nullopt;
		return std::format("panic message did not contain expected '{}': {}",
				   opts.expectPanicMsg, err);
	}

	std::string what = res.reason == DETHV_STOP_EXITED
				   ? std::format("guest exited with status {}", res.exit_code)
				   : std::format("guest stopped with {} at rip 0x{:x}",
						 dethv_stop_reason_str(res.reason), res.fault_rip);
	if (!err.empty())
		what += ": " + err;
	return what;
}

} // namespace

auto main(int argc, char **argv) -> int
{
	auto opts = parseArgs(argc, argv);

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

	Explorer ex(opts, vm);
	dethv_set_hypercall_cb(vm, Explorer::onHypercall, &ex);
	dethv_set_snapshot_on_hc(vm, true);

	/* Boot up to the runtime's snapshot point */
	dethv_run_result_t res;
	ex.startExecution();
	dethv_run(vm, &res);
	if (res.reason != DETHV_STOP_SNAPSHOT || !ex.initialised()) {
		auto why = describeStop(vm, res, opts);
		fatal(std::format("the guest did not reach the DPOR snapshot point ({}); was it built "
				  "with dpor-cc?",
				  why ? *why : "clean exit"));
	}
	auto *snap = dethv_snapshot_take(vm);
	if (!snap)
		fatal("cannot take the snapshot");

	/* GenMC (configured after DPOR_HC_INIT so guest mode flags are known) */
	Config conf;
	conf.mode = ExplorationMode::verify;
	conf.model = opts.model;
	conf.isDepTrackingModel = isDepTracking(opts.model);
	conf.schedulePolicy = SchedulePolicy::WF;
	conf.ipr = opts.lockOpt;
	conf.disableBAM = true;
	conf.instructionCaching = false;
	conf.disableInitializationChecks =
		(ex.initFlags() & (DPOR_INIT_FLAG_NO_NA | DPOR_INIT_FLAG_NO_UNINIT)) != 0;
	conf.printExecGraphs = opts.printGraphs;
	conf.printBlockedExecs = opts.printBlocked;
	conf.printErrorTrace = opts.printErrorTrace;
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
	auto driver = std::make_unique<DetHVDriver>(std::make_shared<const Config>(conf));
	ex.attachDriver(driver.get());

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
		ex.startExecution(errorReplay);
		if (dethv_snapshot_restore(vm, snap) < 0)
			fatal("snapshot restore failed");
		if (opts.trace)
			std::fprintf(stderr, "[dethv-dpor] run %" PRIu64 "%s\n", runs + 1,
				     errorReplay ? " (replay to report an error)" : "");
		dethv_run(vm, &res);
		++runs;
		dirtyPages += res.dirty_pages;

		if (res.reason == DETHV_STOP_HYPERCALL) {
			/* ended by GenMC: complete, blocked, or error (deadlock checked after
			 * handleExecutionEnd() so moot executions are excluded) */
		} else if (res.reason == DETHV_STOP_EXITED || res.reason == DETHV_STOP_CRASH_SEGV ||
			   res.reason == DETHV_STOP_CRASH_ILL || res.reason == DETHV_STOP_CRASH_FPE ||
			   res.reason == DETHV_STOP_CRASH_ABRT || res.reason == DETHV_STOP_CRASH_BUS ||
			   res.reason == DETHV_STOP_CRASH_TRAP) {
			auto failure = describeStop(vm, res, opts);
			if (failure && !errorReplay) {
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
		const auto blockedBefore = driver->getResult().exploredBlocked;
		driver->handleExecutionEnd();
		if (opts.outcomes && driver->getResult().explored > completeBefore)
			++outcomes[stdoutOf(vm)];
		if (res.reason == DETHV_STOP_HYPERCALL && !errorReplay && !driver->getResult().status &&
		    driver->getResult().exploredBlocked > blockedBefore) {
			if (auto dl = ex.deadlocked()) {
				++failedRuns;
				++failures[*dl];
				deadlock = !opts.keepGoing;
			}
		}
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
	if (opts.revisitXray)
		ex.printRevisitXray();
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
