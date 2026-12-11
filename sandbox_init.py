"""
In-namespace launcher for sandbox.run_sandboxed(). Not imported by the app.

Started by sandbox.py as:
    unshare --user --map-root-user --mount --net --pid --ipc --uts --fork \
            --kill-child <python> -I -S sandbox_init.py <config.json>

so it runs as PID 1 of fresh user/mount/net/pid/ipc/uts namespaces. It:

1. builds a new root on a tmpfs containing only read-only system dirs
   (/usr, /lib, ... and a few /etc files), the agent's work tree, a private
   home, a fresh /tmp, minimal /dev and a new /proc;
2. pivot_root()s into it and detaches the old root, so nothing of the host
   filesystem (app source, .env, RAG database, upload chunks, secret files)
   is reachable any more;
3. brings up loopback only (the net namespace has no other interface) and
   relays 127.0.0.1:3128 to the host's allowlisting egress proxy, which is
   reachable only through a Unix socket bind-mounted at /run/egress;
4. forks the agent with every capability dropped (bounding set emptied,
   securebits NOROOT locked, no_new_privs) and a caller-supplied minimal
   environment, waits for it and exits with its status.

Stdlib only; everything is imported before pivot_root.
"""
import asyncio
import ctypes
import ctypes.util
import fcntl
import json
import os
import platform
import socket
import struct
import sys
import threading

libc = ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6", use_errno=True)
libc.mount.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_ulong, ctypes.c_char_p]
libc.umount2.argtypes = [ctypes.c_char_p, ctypes.c_int]

MS_RDONLY, MS_NOSUID, MS_NODEV, MS_NOEXEC = 1, 2, 4, 8
MS_REMOUNT, MS_BIND, MS_REC, MS_PRIVATE = 32, 4096, 16384, 1 << 18
MNT_DETACH = 2
ST_FLAGS = {1: MS_RDONLY, 2: MS_NOSUID, 4: MS_NODEV, 8: MS_NOEXEC}
SYS_PIVOT_ROOT = {"x86_64": 155, "aarch64": 41}

PR_CAPBSET_DROP, PR_SET_SECUREBITS, PR_SET_NO_NEW_PRIVS, PR_CAP_AMBIENT = 24, 28, 38, 47
PR_CAP_AMBIENT_CLEAR_ALL = 4
# NOROOT | NOROOT_LOCKED | NO_SETUID_FIXUP | NO_SETUID_FIXUP_LOCKED | KEEP_CAPS_LOCKED
SECUREBITS = 0x01 | 0x02 | 0x04 | 0x08 | 0x20

RELAY_PORT = 3128
EGRESS_SOCK = "/run/egress/proxy.sock"


def _check(rc: int, what: str) -> None:
    if rc != 0:
        err = ctypes.get_errno()
        raise OSError(err, f"{what}: {os.strerror(err)}")


def mount(src, target, fstype, flags, data=None):
    enc = lambda v: v.encode() if isinstance(v, str) else v  # noqa: E731
    _check(libc.mount(enc(src), enc(target), enc(fstype), flags, enc(data)), f"mount {target}")


def _locked_flags(path: str) -> int:
    f = os.statvfs(path).f_flag
    return sum(ms for st, ms in ST_FLAGS.items() if f & st)


def bind(src: str, dst: str, writable: bool = False) -> None:
    if os.path.isdir(src):
        os.makedirs(dst, exist_ok=True)
    else:
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        open(dst, "a").close()
    mount(src, dst, None, MS_BIND | MS_REC)
    flags = MS_REMOUNT | MS_BIND | MS_NOSUID | _locked_flags(src)
    if not writable:
        flags |= MS_RDONLY
    mount(None, dst, None, flags)


def build_root(cfg: dict) -> None:
    root = cfg["root"]
    mount(None, "/", None, MS_REC | MS_PRIVATE)
    mount("tmpfs", root, "tmpfs", MS_NOSUID | MS_NODEV, "size=16m,mode=755")

    for path in cfg["ro_binds"]:
        if os.path.lexists(path) and not os.path.islink(path):
            bind(path, root + path)
        elif os.path.islink(path):  # e.g. /bin -> usr/bin on merged-/usr systems
            os.makedirs(os.path.dirname(root + path), exist_ok=True)
            os.symlink(os.readlink(path), root + path)

    bind(cfg["work"], root + "/work", writable=True)
    bind(cfg["home"], root + "/home/agent", writable=True)
    bind(cfg["egress_dir"], root + "/run/egress", writable=True)

    os.makedirs(root + "/tmp", exist_ok=True)
    mount("tmpfs", root + "/tmp", "tmpfs", MS_NOSUID | MS_NODEV, f"size={cfg['tmp_mb']}m,mode=1777")
    os.makedirs(root + "/dev", exist_ok=True)
    mount("tmpfs", root + "/dev", "tmpfs", MS_NOSUID | MS_NOEXEC, "size=1m,mode=755")
    for dev in ("null", "zero", "full", "random", "urandom"):
        bind("/dev/" + dev, root + "/dev/" + dev, writable=True)
    os.makedirs(root + "/proc", exist_ok=True)
    mount("proc", root + "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC)

    # pivot_root(".", ".") then detach the old root stacked underneath.
    os.chdir(root)
    nr = SYS_PIVOT_ROOT.get(platform.machine())
    if nr is None:
        raise OSError("unsupported architecture for pivot_root")
    _check(libc.syscall(nr, b".", b"."), "pivot_root")
    _check(libc.umount2(b".", MNT_DETACH), "umount old root")
    os.chdir("/")
    mount(None, "/", None, MS_REMOUNT | MS_BIND | MS_RDONLY | MS_NOSUID | MS_NODEV)


def loopback_up() -> None:
    SIOCGIFFLAGS, SIOCSIFFLAGS, IFF_UP = 0x8913, 0x8914, 0x1
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        req = struct.pack("16sh", b"lo", 0)
        flags = struct.unpack("16sh", fcntl.ioctl(s, SIOCGIFFLAGS, req))[1]
        fcntl.ioctl(s, SIOCSIFFLAGS, struct.pack("16sh", b"lo", flags | IFF_UP))


def start_relay() -> None:
    async def pipe(r, w):
        try:
            while data := await r.read(65536):
                w.write(data)
                await w.drain()
        except (ConnectionError, OSError):
            pass
        finally:
            w.close()

    async def handle(r, w):
        try:
            ur, uw = await asyncio.open_unix_connection(EGRESS_SOCK)
        except OSError:
            w.close()
            return
        await asyncio.gather(pipe(r, uw), pipe(ur, w))

    ready = threading.Event()

    def run():
        loop = asyncio.new_event_loop()
        loop.run_until_complete(asyncio.start_server(handle, "127.0.0.1", RELAY_PORT))
        ready.set()
        loop.run_forever()

    threading.Thread(target=run, daemon=True).start()
    ready.wait(5)


def drop_privileges() -> None:
    prctl = libc.prctl
    _check(prctl(PR_SET_SECUREBITS, SECUREBITS, 0, 0, 0), "securebits")
    for cap in range(64):
        if prctl(PR_CAPBSET_DROP, cap, 0, 0, 0) != 0 and ctypes.get_errno() != 22:  # EINVAL: past last cap
            _check(-1, f"capbset drop {cap}")
    prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0)
    _check(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), "no_new_privs")


def main() -> int:
    with open(sys.argv[1]) as f:
        cfg = json.load(f)
    build_root(cfg)
    loopback_up()

    # Fork before starting the relay thread (fork in a threaded process is
    # unsafe); the agent waits on a pipe until the relay is listening.
    gate_r, gate_w = os.pipe()
    pid = os.fork()
    if pid == 0:
        try:
            os.close(gate_w)
            os.read(gate_r, 1)
            os.close(gate_r)
            drop_privileges()
            os.chdir("/work")
            os.execvpe(cfg["argv"][0], cfg["argv"], cfg["env"])
        except BaseException as exc:  # noqa: BLE001
            os.write(2, f"sandbox: cannot start agent: {exc}\n".encode())
        os._exit(127)
    os.close(gate_r)
    start_relay()
    os.write(gate_w, b"1")
    os.close(gate_w)
    while True:
        try:
            wpid, status = os.waitpid(-1, 0)
        except ChildProcessError:
            return 1
        if wpid == pid:
            return os.waitstatus_to_exitcode(status) & 0xFF


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:  # noqa: BLE001
        os.write(2, f"sandbox: setup failed: {exc}\n".encode())
        sys.exit(125)
