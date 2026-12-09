#!/usr/bin/env python3
"""Disable AMD Zen SpecLockMap (MSRC001_1020[54]) for exact ExRetCond PMU counting.

AMD Zen CPUs (Family 17h / 19h: Zen 1 through Zen 4) implement a SpecLockMap
microarchitectural optimization that speculatively executes past LOCK-prefixed
instructions. When a speculative window rolls back (e.g., on a host interrupt),
architectural state is restored cleanly, but the ExRetCond (0xD1) performance
counter does not roll back, causing sporadic +1/+2 branch overcounts under KVM
and breaking exact deterministic thread preemption in DetHV.

Setting bit 54 (DisSpecLockMap) of MSRC001_1020 (MSR_AMD64_LS_CFG) on every
host CPU fixes this with negligible overhead, matching Mozilla rr's
zen_workaround.py. Writes do not persist across reboot; on success this script
creates /run/dethv-zen-workaround (in tmpfs, cleared automatically on reboot)
so unprivileged DetHV processes can verify the workaround is active.
"""

import argparse
import ctypes
import os
import struct
import subprocess
import sys

MSR_AMD64_LS_CFG = 0xC0011020
BIT_DIS_SPECLOCKMAP = 1 << 54
MARKER_PATH = "/run/dethv-zen-workaround"
AFFECTED_FAMILIES = {0x17, 0x19}


def detect_cpu_vendor_family() -> tuple[str, int]:
    vendor = ""
    family = 0
    try:
        with open("/proc/cpuinfo", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("vendor_id") and not vendor:
                    vendor = line.split(":", 1)[1].strip()
                elif line.startswith("cpu family") and not family:
                    family = int(line.split(":", 1)[1].strip())
                if vendor and family:
                    break
    except OSError:
        pass
    return vendor, family


def online_cpus() -> list[int]:
    try:
        text = open("/sys/devices/system/cpu/online", "r", encoding="utf-8").read().strip()
        cpus: list[int] = []
        for part in text.split(","):
            if "-" in part:
                lo, hi = part.split("-", 1)
                cpus.extend(range(int(lo), int(hi) + 1))
            elif part:
                cpus.append(int(part))
        if cpus:
            return sorted(set(cpus))
    except OSError:
        pass
    return sorted(int(c) for c in os.listdir("/dev/cpu") if c.isdigit())


def ensure_msr_module() -> None:
    if os.path.exists("/dev/cpu/0/msr"):
        return
    res = subprocess.run(["modprobe", "msr"], capture_output=True, text=True)
    if res.returncode != 0:
        sys.stderr.write(f"error: `modprobe msr` failed: {res.stderr.strip()}\n")
        sys.stderr.write("Try running as root / with sudo.\n")
        sys.exit(1)


def read_msr(cpu: int) -> int:
    path = f"/dev/cpu/{cpu}/msr"
    try:
        fd = os.open(path, os.O_RDONLY)
    except PermissionError as e:
        sys.stderr.write(f"error: {e}\nTry running as root / with sudo.\n")
        sys.exit(1)
    try:
        os.lseek(fd, MSR_AMD64_LS_CFG, os.SEEK_SET)
        return struct.unpack("<Q", os.read(fd, 8))[0]
    except OSError as e:
        sys.stderr.write(f"error reading MSR 0x{MSR_AMD64_LS_CFG:x} on cpu{cpu}: {e}\n")
        sys.exit(1)
    finally:
        os.close(fd)


def write_msr(cpu: int, val: int) -> None:
    path = f"/dev/cpu/{cpu}/msr"
    try:
        fd = os.open(path, os.O_WRONLY)
    except PermissionError as e:
        sys.stderr.write(f"error: {e}\nTry running as root / with sudo.\n")
        sys.exit(1)
    try:
        os.lseek(fd, MSR_AMD64_LS_CFG, os.SEEK_SET)
        os.write(fd, struct.pack("<Q", val))
    except PermissionError as e:
        sys.stderr.write(
            f"error writing MSR 0x{MSR_AMD64_LS_CFG:x} on cpu{cpu}: {e}\n"
            "If UEFI Secure Boot / kernel lockdown is enabled, MSR writes from user space are blocked.\n"
        )
        sys.exit(1)
    except OSError as e:
        sys.stderr.write(f"error writing MSR 0x{MSR_AMD64_LS_CFG:x} on cpu{cpu}: {e}\n")
        sys.exit(1)
    finally:
        os.close(fd)


def test_ssb_prctl() -> str:
    """Verify kernel per-process SSB mitigation does not clobber MSRC001_1020[54]."""
    lib = ctypes.CDLL(None)
    prctl = lib.prctl
    prctl.restype = ctypes.c_int
    prctl.argtypes = (ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong)
    PR_GET_SPECULATION_CTRL = 52
    PR_SET_SPECULATION_CTRL = 53
    PR_SPEC_STORE_BYPASS = 0
    PR_SPEC_PRCTL = 1 << 0
    PR_SPEC_DISABLE = 1 << 2

    mode = prctl(PR_GET_SPECULATION_CTRL, PR_SPEC_STORE_BYPASS, 0, 0, 0)
    if mode >= 0 and (mode & PR_SPEC_PRCTL):
        if prctl(PR_SET_SPECULATION_CTRL, PR_SPEC_STORE_BYPASS, PR_SPEC_DISABLE, 0, 0) == 0:
            return "mitigated"
        return "unknown"
    return "immutable"


def update_marker(enabled: bool, family: int, ncpus: int) -> None:
    if enabled:
        try:
            with open(MARKER_PATH, "w", encoding="utf-8") as f:
                f.write(f"family=0x{family:x} cpus={ncpus} msr=0x{MSR_AMD64_LS_CFG:x} bit=54\n")
            os.chmod(MARKER_PATH, 0o644)
        except OSError as e:
            sys.stderr.write(f"warning: could not write {MARKER_PATH}: {e}\n")
    else:
        try:
            os.unlink(MARKER_PATH)
        except FileNotFoundError:
            pass
        except OSError as e:
            sys.stderr.write(f"warning: could not remove {MARKER_PATH}: {e}\n")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Disable AMD Zen SpecLockMap (MSRC001_1020[54]) for exact DetHV ExRetCond preemption."
    )
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--check", action="store_true", help="Check whether SpecLockMap is disabled on all online CPUs")
    group.add_argument("--reset", action="store_true", help="Re-enable SpecLockMap (clear bit 54) on all online CPUs")
    parser.add_argument("--force", action="store_true", help="Run even if CPU is not AMD Family 17h/19h")
    args = parser.parse_args()

    vendor, family = detect_cpu_vendor_family()
    if not args.force and (vendor != "AuthenticAMD" or family not in AFFECTED_FAMILIES):
        print(f"CPU is {vendor or 'unknown'} family 0x{family:x}; AMD Zen SpecLockMap workaround not required.")
        return 0

    ensure_msr_module()
    cpus = online_cpus()
    if not cpus:
        sys.stderr.write("error: no online CPUs found\n")
        return 1

    if not args.check:
        for cpu in cpus:
            val = read_msr(cpu)
            if args.reset:
                if val & BIT_DIS_SPECLOCKMAP:
                    write_msr(cpu, val & ~BIT_DIS_SPECLOCKMAP)
            else:
                if not (val & BIT_DIS_SPECLOCKMAP):
                    write_msr(cpu, val | BIT_DIS_SPECLOCKMAP)

    ssb_status = test_ssb_prctl() if not args.reset else "reset"
    after = [bool(read_msr(cpu) & BIT_DIS_SPECLOCKMAP) for cpu in cpus]

    if all(after):
        if not args.check:
            update_marker(True, family, len(cpus))
        print(f"Zen SpecLockMap workaround active on all {len(cpus)} CPUs (family=0x{family:x}, ssb={ssb_status}).")
        return 0

    if args.reset:
        update_marker(False, family, len(cpus))
        if not any(after):
            print(f"Zen SpecLockMap workaround disabled on all {len(cpus)} CPUs.")
            return 0
        sys.stderr.write("warning: SpecLockMap bit 54 still set on some CPUs after --reset.\n")
        return 1

    if args.check:
        enabled_cnt = sum(after)
        print(f"Zen SpecLockMap workaround NOT active ({enabled_cnt}/{len(cpus)} CPUs have bit 54 set).")
        return 1

    update_marker(False, family, len(cpus))
    sys.stderr.write(
        "error: MSRC001_1020[54] did not stick after write (kernel SSB mitigation may be resetting LS_CFG).\n"
        "See https://github.com/rr-debugger/rr/wiki/Zen for persistent kernel boot parameters.\n"
    )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
