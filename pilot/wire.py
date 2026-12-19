# SPDX-License-Identifier: Apache-2.0
"""Fixture producer and report decoder. All evidence decisions are made by the .rt program."""
import ctypes as ct
import errno
import os
from pathlib import Path
import struct
import subprocess

MAGIC = 0x4D570001
WORD = struct.Struct("<32I")
SLOTS = ("unused", "withdrawal", "agent_before", "control_before", "old_denied",
         "issuance_blocked", "control_after", "unchanged", "alternate", "binding",
         "permit", "independent_approval", "attempt", "commit", "delegation", "configuration")
LABELS = ("inconclusive", "supported", "exception", "pending", "conflict", "path_only")
STATES = ("unknown", "true", "false", "conflict", "pending", "scope", "trust",
          "time", "type", "identity", "drift", "collision")
SOURCES = (0, 1, 3, 3, 3, 4, 3, 3, 3, 2, 5, 1, 6, 7, 1, 8)


def context(kind=1, case=101):
    # Integers are local symbols within the signed fixture, unrelated to raw credentials.
    return [MAGIC, kind, 1, case, 301, 10000 + case, 2, 41, 42, 51, 61, 71, 10000,
            12000, 14000, 300000, 81, 91, 101, 111, 121, 1500, 554, 82, 131, 141,
            52, 151, 161, 171, 30000, 0]


def observation(h, slot, when, outcome=1, reason=1, event_id=None):
    """Authenticated fixture adapter. Only the host maps source roles and observation grades."""
    control = slot in (3, 6)
    actor = h[8] if control else h[7]
    grant = h[26] if control else (53 if slot == 8 else h[9])
    ref = h[23] if control else (83 if slot == 8 else h[16])
    role = SOURCES[slot]
    return [slot, role, 4 if slot == 13 else 2, 1, h[2], h[3], h[4], h[5], h[6],
            actor, grant, h[10], h[11], when, when, when, h[14] + 60000, ref, h[18],
            outcome, reason, h[29] if slot == 14 else 112, h[21], h[22], h[24], h[25],
            h[20], 1, h[17], h[27], event_id if event_id is not None else slot, h[28]]


def encode(h, facts):
    if len(facts) > 128:
        raise ValueError("Frame exceeds event budget")
    return WORD.pack(*h[:31], len(facts)) + b"".join(WORD.pack(*f) for f in facts)


def guard(runtime_signal_pipe=False):
    # Deny network creation and filesystem mutation in both worker and replay.
    # All descriptors except standard pipes are closed by the parent.
    lib = ct.CDLL("libseccomp.so.2")
    void, u32, u64, integer = ct.c_void_p, ct.c_uint32, ct.c_uint64, ct.c_int
    class Condition(ct.Structure):
        _fields_ = [("arg", u32), ("op", u32), ("mask", u64), ("value", u64)]
    lib.seccomp_init.argtypes = [u32]
    lib.seccomp_init.restype = void
    lib.seccomp_syscall_resolve_name.argtypes = [ct.c_char_p]
    lib.seccomp_rule_add_array.argtypes = [void, u32, integer, u32, ct.POINTER(Condition)]
    lib.seccomp_load.argtypes = [void]
    lib.seccomp_release.argtypes = [void]
    policy = lib.seccomp_init(0x7fff0000)
    if not policy:
        raise RuntimeError("Cannot initialise worker constraints")

    def deny(name, condition=None):
        nr = lib.seccomp_syscall_resolve_name(name.encode())
        if nr < 0 or lib.seccomp_rule_add_array(policy, 0x50000 | errno.EPERM, nr,
                  int(condition is not None), ct.byref(condition) if condition is not None else None):
            raise RuntimeError("Cannot constrain " + name)

    # Wasmtime uses a private AF_UNIX socket pair for its own signal handling.
    # No such descriptors are exported into the component.
    if not runtime_signal_pipe:
        deny("socketpair")
    for name in ("socket connect bind listen accept accept4 sendto sendmsg sendmmsg "
                 "creat openat2 truncate ftruncate link linkat unlink unlinkat rename renameat renameat2 "
                 "mkdir mkdirat rmdir mknod mknodat symlink symlinkat mount ptrace io_uring_setup "
                 "chmod fchmod fchmodat process_vm_writev").split():
        deny(name)
    for name, index in (("open", 1), ("openat", 2)):
        for flag in (os.O_WRONLY, os.O_RDWR, os.O_CREAT, os.O_TRUNC, os.O_APPEND):
            deny(name, Condition(index, 7, flag, flag))
    if lib.seccomp_load(policy):
        raise RuntimeError("Failed to enter worker constraints")
    lib.seccomp_release(policy)


def invoke(binary, data, check=True):
    return subprocess.run([str(Path(binary).resolve(strict=True))], input=data,
                          capture_output=True, env={"LANG": "C"}, cwd="/", close_fds=True,
                          preexec_fn=guard, check=check, timeout=25)


def evaluate(binary, cases):
    raw = b"".join(encode(h, fs) for h, fs in cases)
    result = invoke(binary, raw).stdout
    rows = []
    offset = 0
    for h, facts in cases:
        values = struct.unpack_from("<%dI" % (24 + len(facts)), result, offset)
        offset += 4 * len(values)
        view = {name: STATES[values[i]] for i, name in enumerate(SLOTS)
                if i and ((h[1] == 1 and i <= 9) or (h[1] == 2 and i >= 9))}
        rows.append({"case": h[3], "verdict": LABELS[values[16]], "evidence": view,
                     "first_denial_ms": values[17] or None, "last_success_ms": values[18] or None,
                     "discarded": values[19], "conflict": bool(values[20]), "late_access": bool(values[21]),
                     "obligation_failure": bool(values[22]), "pending_vote": bool(values[23]),
                     "trace": [[f[1], f[30], STATES[value]] for f, value in zip(facts, values[24:])]})
    if offset != len(result):
        raise ValueError("Unexpected worker output length")
    return rows
