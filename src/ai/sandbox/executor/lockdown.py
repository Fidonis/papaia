"""What a run is held to before its first line runs (ADR 0061).

Everything here works without any privilege: resource limits, Landlock where the kernel has
it, and a seccomp filter. The filter stays for the life of the process and of every process
it starts; the kernel refuses to remove it.
"""

from __future__ import annotations

import ctypes
import os
import platform
import resource
import struct

_libc = ctypes.CDLL(None, use_errno=True)

PR_SET_NO_NEW_PRIVS = 38
PR_SET_SECCOMP = 22
SECCOMP_MODE_FILTER = 2

SECCOMP_RET_KILL_PROCESS = 0x80000000
SECCOMP_RET_ERRNO = 0x00050000
SECCOMP_RET_ALLOW = 0x7FFF0000
EPERM = 1
ENOSYS = 38
EAFNOSUPPORT = 97

AUDIT_ARCH = {"x86_64": 0xC000003E, "aarch64": 0xC00000B7}
# The x32 calls of x86_64 carry this bit and would be read as other numbers.
X32_BIT = 0x40000000

# Numbers of the system calls of each architecture, from the kernel headers
# (asm/unistd_64.h and asm-generic/unistd.h). tests/test_sandbox_executor.py compares them
# with the headers of the host.
SYSCALLS: dict[str, dict[str, int]] = {
    "x86_64": {
        "socket": 41, "socketpair": 53, "connect": 42, "bind": 49, "listen": 50, "accept": 43,
        "accept4": 288, "clone": 56, "clone3": 435, "ptrace": 101, "process_vm_readv": 310,
        "process_vm_writev": 311, "kcmp": 312, "pidfd_getfd": 438, "pidfd_send_signal": 424,
        "unshare": 272, "setns": 308, "mount": 165, "umount2": 166, "pivot_root": 155,
        "chroot": 161, "move_mount": 429, "open_tree": 428, "fsopen": 430, "fsmount": 432,
        "fsconfig": 431, "fspick": 433, "mount_setattr": 442, "bpf": 321,
        "perf_event_open": 298, "userfaultfd": 323, "keyctl": 250, "add_key": 248,
        "request_key": 249, "io_uring_setup": 425, "io_uring_enter": 426,
        "io_uring_register": 427, "shmget": 29, "shmat": 30, "shmdt": 67, "shmctl": 31,
        "semget": 64, "semop": 65, "semtimedop": 220, "semctl": 66, "msgget": 68, "msgsnd": 69,
        "msgrcv": 70, "msgctl": 71, "mq_open": 240, "mq_unlink": 241, "mq_timedsend": 242,
        "mq_timedreceive": 243, "mq_notify": 244, "mq_getsetattr": 245, "setxattr": 188,
        "lsetxattr": 189, "fsetxattr": 190, "removexattr": 197, "lremovexattr": 198,
        "fremovexattr": 199, "setxattrat": 463, "removexattrat": 466, "init_module": 175,
        "finit_module": 313, "delete_module": 176, "kexec_load": 246, "kexec_file_load": 320,
        "reboot": 169, "swapon": 167, "swapoff": 168, "acct": 163, "quotactl": 179,
        "name_to_handle_at": 303, "open_by_handle_at": 304, "ioprio_set": 251,
        "migrate_pages": 256, "move_pages": 279, "mbind": 237, "set_mempolicy": 238,
        "fanotify_init": 300, "memfd_secret": 447, "prlimit64": 302, "setpriority": 141,
        "sched_setscheduler": 144, "sched_setparam": 142, "sched_setattr": 314,
        "sched_setaffinity": 203, "syslog": 103,
    },
    "aarch64": {
        "socket": 198, "socketpair": 199, "connect": 203, "bind": 200, "listen": 201,
        "accept": 202, "accept4": 242, "clone": 220, "clone3": 435, "ptrace": 117,
        "process_vm_readv": 270, "process_vm_writev": 271, "kcmp": 272, "pidfd_getfd": 438,
        "pidfd_send_signal": 424, "unshare": 97, "setns": 268, "mount": 40, "umount2": 39,
        "pivot_root": 41, "chroot": 51, "move_mount": 429, "open_tree": 428, "fsopen": 430,
        "fsmount": 432, "fsconfig": 431, "fspick": 433, "mount_setattr": 442, "bpf": 280,
        "perf_event_open": 241, "userfaultfd": 282, "keyctl": 219, "add_key": 217,
        "request_key": 218, "io_uring_setup": 425, "io_uring_enter": 426,
        "io_uring_register": 427, "shmget": 194, "shmat": 196, "shmdt": 197, "shmctl": 195,
        "semget": 190, "semop": 193, "semtimedop": 192, "semctl": 191, "msgget": 186,
        "msgsnd": 189, "msgrcv": 188, "msgctl": 187, "mq_open": 180, "mq_unlink": 181,
        "mq_timedsend": 182, "mq_timedreceive": 183, "mq_notify": 184, "mq_getsetattr": 185,
        "setxattr": 5, "lsetxattr": 6, "fsetxattr": 7, "removexattr": 14, "lremovexattr": 15,
        "fremovexattr": 16, "setxattrat": 463, "removexattrat": 466, "init_module": 105,
        "finit_module": 273, "delete_module": 106, "kexec_load": 104, "kexec_file_load": 294,
        "reboot": 142, "swapon": 224, "swapoff": 225, "acct": 89, "quotactl": 60,
        "name_to_handle_at": 264, "open_by_handle_at": 265, "ioprio_set": 30,
        "migrate_pages": 238, "move_pages": 239, "mbind": 235, "set_mempolicy": 237,
        "fanotify_init": 262, "memfd_secret": 447, "prlimit64": 261, "setpriority": 140,
        "sched_setscheduler": 119, "sched_setparam": 118, "sched_setattr": 274,
        "sched_setaffinity": 122, "syslog": 116,
    },
}

# Refused whatever the arguments: looking into or steering other processes, namespaces and
# mounts, kernel interfaces no calculation needs, and everything that outlives the processes
# of a run (System V and POSIX queues, shared memory, semaphores, extended attributes), which
# would carry data from one run into the next.
DENIED = (
    "ptrace", "process_vm_readv", "process_vm_writev", "kcmp", "pidfd_getfd",
    "pidfd_send_signal", "unshare", "setns", "mount", "umount2", "pivot_root", "chroot",
    "move_mount", "open_tree", "fsopen", "fsmount", "fsconfig", "fspick", "mount_setattr",
    "bpf", "perf_event_open", "userfaultfd", "keyctl", "add_key", "request_key",
    "io_uring_setup", "io_uring_enter", "io_uring_register", "shmget", "shmat", "shmdt",
    "shmctl", "semget", "semop", "semtimedop", "semctl", "msgget", "msgsnd", "msgrcv",
    "msgctl", "mq_open", "mq_unlink", "mq_timedsend", "mq_timedreceive", "mq_notify",
    "mq_getsetattr", "setxattr", "lsetxattr", "fsetxattr", "removexattr", "lremovexattr",
    "fremovexattr", "setxattrat", "removexattrat", "init_module", "finit_module",
    "delete_module", "kexec_load", "kexec_file_load", "reboot", "swapon", "swapoff", "acct",
    "quotactl", "name_to_handle_at", "open_by_handle_at", "ioprio_set", "migrate_pages",
    "move_pages", "mbind", "set_mempolicy", "fanotify_init", "memfd_secret", "syslog",
)
# Without the network no socket is connected, bound or listened on.
DENIED_OFFLINE = ("connect", "bind", "listen", "accept", "accept4")

AF_UNIX, AF_INET, AF_INET6 = 1, 2, 10
SOCK_STREAM = 1
CLONE_NAMESPACES = (
    0x00020000 | 0x02000000 | 0x04000000 | 0x08000000 | 0x10000000 | 0x20000000 | 0x40000000
    | 0x00000080
)

# BPF instruction classes.
_LD, _JMP, _RET, _ALU = 0x00, 0x05, 0x06, 0x04
_W, _ABS, _K = 0x00, 0x20, 0x00
_JEQ, _JGE, _JSET, _AND = 0x10, 0x30, 0x40, 0x50
# Offsets in struct seccomp_data; arguments are read by their low word (little endian).
_NR, _ARCH, _ARGS = 0, 4, 16


def _op(code: int, k: int, jt: int = 0, jf: int = 0) -> bytes:
    return struct.pack("HBBI", code, jt, jf, k & 0xFFFFFFFF)


def _load(offset: int) -> bytes:
    return _op(_LD | _W | _ABS, offset)


def _ret(value: int) -> bytes:
    return _op(_RET | _K, value)


def _arg(index: int) -> int:
    return _ARGS + 8 * index


def build_filter(machine: str, network: bool) -> bytes:
    """The classic BPF program of a run on `machine`. Every branch of a rule returns, so the
    jumps stay short."""
    numbers = SYSCALLS[machine]
    program = [
        _load(_ARCH),
        _op(_JMP | _JEQ | _K, AUDIT_ARCH[machine], 1, 0),
        _ret(SECCOMP_RET_KILL_PROCESS),
        _load(_NR),
    ]
    if machine == "x86_64":
        program += [_op(_JMP | _JGE | _K, X32_BIT, 0, 1), _ret(SECCOMP_RET_KILL_PROCESS)]

    def rule(name: str, body: list[bytes]) -> None:
        # Skip the body unless the call is `name`; the number is still loaded then.
        program.append(_op(_JMP | _JEQ | _K, numbers[name], 0, len(body)))
        program.extend(body)

    deny = _ret(SECCOMP_RET_ERRNO | EPERM)
    allow = _ret(SECCOMP_RET_ALLOW)
    for name in DENIED + (() if network else DENIED_OFFLINE):
        rule(name, [deny])
    # The C library falls back to clone, whose flags a filter can read.
    rule("clone3", [_ret(SECCOMP_RET_ERRNO | ENOSYS)])
    rule("clone", [_load(_arg(0)), _op(_JMP | _JSET | _K, CLONE_NAMESPACES, 0, 1), deny, allow])
    # Only a connected pair of streams, for event loops and pipes within the run. A datagram
    # pair could be connected again to the control socket.
    rule(
        "socketpair",
        [
            _load(_arg(0)),
            _op(_JMP | _JEQ | _K, AF_UNIX, 0, 4),
            _load(_arg(1)),
            _op(_ALU | _AND | _K, 0x0F),
            _op(_JMP | _JEQ | _K, SOCK_STREAM, 0, 1),
            allow,
            deny,
        ],
    )
    refused = _ret(SECCOMP_RET_ERRNO | EAFNOSUPPORT)
    if network:
        # IPv4 and IPv6 only: never a Unix socket, so the control socket stays out of reach.
        rule(
            "socket",
            [
                _load(_arg(0)),
                _op(_JMP | _JEQ | _K, AF_INET, 1, 0),
                _op(_JMP | _JEQ | _K, AF_INET6, 0, 1),
                allow,
                refused,
            ],
        )
    else:
        rule("socket", [refused])
    # Limits, priority and scheduling of the own process only: the supervisor shares the user.
    for name, index in (
        ("prlimit64", 0),
        ("sched_setscheduler", 0),
        ("sched_setparam", 0),
        ("sched_setattr", 0),
        ("sched_setaffinity", 0),
    ):
        rule(name, [_load(_arg(index)), _op(_JMP | _JEQ | _K, 0, 0, 1), allow, deny])
    rule(
        "setpriority",
        [
            _load(_arg(0)),
            _op(_JMP | _JEQ | _K, 0, 0, 3),  # PRIO_PROCESS
            _load(_arg(1)),
            _op(_JMP | _JEQ | _K, 0, 0, 1),
            allow,
            deny,
        ],
    )
    program.append(allow)
    return b"".join(program)


class _SockFprog(ctypes.Structure):
    _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]


def _prctl(option: int, *args: object) -> None:
    if _libc.prctl(option, *args) != 0:
        raise OSError(ctypes.get_errno(), "prctl failed")


def install_filter(network: bool) -> None:
    """Install the filter in the calling process, which must have one thread. Raises when
    the kernel refuses: a run never starts without it."""
    machine = platform.machine()
    program = build_filter(machine, network)
    buffer = ctypes.create_string_buffer(program, len(program))
    filled = _SockFprog(len(program) // 8, ctypes.cast(buffer, ctypes.c_void_p).value)
    _prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
    _prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, ctypes.byref(filled), 0, 0)


# ── Landlock ────────────────────────────────────────────────────────────────

_SYS_CREATE, _SYS_ADD_RULE, _SYS_RESTRICT = 444, 445, 446
_RULE_PATH_BENEATH = 1
_CREATE_RULESET_VERSION = 1
_EXECUTE, _WRITE_FILE, _READ_FILE, _READ_DIR = 1 << 0, 1 << 1, 1 << 2, 1 << 3
# The rights of the first ABI (bits 0 to 12); a kernel that knows more grants those anyway.
_ALL = (1 << 13) - 1
_READ = _EXECUTE | _READ_FILE | _READ_DIR
_FILE_ONLY = _EXECUTE | _WRITE_FILE | _READ_FILE


class _Ruleset(ctypes.Structure):
    _fields_ = [("handled_access_fs", ctypes.c_uint64)]


class _PathBeneath(ctypes.Structure):
    _pack_ = 1
    _fields_ = [("allowed_access", ctypes.c_uint64), ("parent_fd", ctypes.c_int32)]


def landlock_abi() -> int:
    """The version of Landlock this kernel offers, 0 where it offers none."""
    version = ctypes.c_uint32(_CREATE_RULESET_VERSION)
    return max(0, _libc.syscall(_SYS_CREATE, None, ctypes.c_size_t(0), version))


def landlock(readable: tuple[str, ...], writable: tuple[str, ...]) -> bool:
    """Allow only these trees, where the kernel offers Landlock; False where it does not.
    A second line only: the container is read-only and holds no secret."""
    attributes = _Ruleset(_ALL)
    fd = _libc.syscall(_SYS_CREATE, ctypes.byref(attributes), ctypes.sizeof(attributes), 0)
    if fd < 0:
        return False
    try:
        for paths, rights in ((readable, _READ), (writable, _ALL)):
            for path in paths:
                try:
                    handle = os.open(path, os.O_PATH | os.O_CLOEXEC)
                except OSError:
                    continue
                try:
                    allowed = rights if os.path.isdir(path) else rights & _FILE_ONLY
                    rule = _PathBeneath(allowed, handle)
                    if _libc.syscall(
                        _SYS_ADD_RULE, fd, _RULE_PATH_BENEATH, ctypes.byref(rule), 0
                    ):
                        raise OSError(ctypes.get_errno(), "landlock rule refused")
                finally:
                    os.close(handle)
        _prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
        if _libc.syscall(_SYS_RESTRICT, fd, 0):
            raise OSError(ctypes.get_errno(), "landlock refused")
    finally:
        os.close(fd)
    return True


# ── limits ──────────────────────────────────────────────────────────────────


def limit(cpu_seconds: int, memory_bytes: int, file_bytes: int, open_files: int = 256) -> None:
    """Resource limits of the run. The number of processes is bounded by the container
    (`pids_limit`), since a per-user limit would count the other containers of the user."""
    for name, value in (
        (resource.RLIMIT_CPU, cpu_seconds),
        (resource.RLIMIT_AS, memory_bytes),
        (resource.RLIMIT_FSIZE, file_bytes),
        (resource.RLIMIT_NOFILE, open_files),
        (resource.RLIMIT_CORE, 0),
    ):
        _, hard = resource.getrlimit(name)
        if hard != resource.RLIM_INFINITY:
            value = min(value, hard)
        resource.setrlimit(name, (value, value))


def first_to_be_killed() -> None:
    """Under memory pressure the kernel takes the run, not the supervisor."""
    try:
        with open("/proc/self/oom_score_adj", "w", encoding="ascii") as handle:
            handle.write("1000")
    except OSError:
        pass
