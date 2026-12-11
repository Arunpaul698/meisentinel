"""
Sandbox for running untrusted agent processes (the remediation agent).

run_sandboxed() starts a command inside fresh Linux user/mount/net/pid/ipc/
uts namespaces (via util-linux `unshare`, see sandbox_init.py) so that it:

- sees no host credentials: it gets only the environment the caller passes
  (never os.environ), and none of the host filesystem except read-only
  system directories, its own work tree, a private home and a fresh /tmp;
- cannot reach the RAG database, upload chunks, app source, .env or secret
  files (they are not mounted), nor other tenants' data or the server
  process (separate PID namespace; in-memory stores are not reachable);
- has no network except loopback. Its only way out is an HTTP CONNECT
  proxy (EgressProxy) that runs in this process, is reached through a Unix
  socket, and only opens TLS tunnels (port 443) to an explicit host
  allowlist whose addresses resolve to public IPs.

If the kernel or runtime does not allow unprivileged namespaces, available()
is False and callers must refuse to run the agent (fail closed).

Stdlib only; needs the `unshare` binary (util-linux, present in Debian-based
images such as python:3.11-slim).
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import uuid
from typing import Optional

logger = logging.getLogger("meisentis.sandbox")

INIT_SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sandbox_init.py")
UNSHARE_ARGS = ["--user", "--map-root-user", "--mount", "--net", "--pid", "--ipc", "--uts",
                "--fork", "--kill-child"]
RO_SYSTEM_PATHS = [
    "/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32",
    "/etc/alternatives", "/etc/ssl", "/etc/ca-certificates", "/etc/ld.so.cache",
    "/etc/ld.so.conf", "/etc/ld.so.conf.d", "/etc/passwd", "/etc/group",
    "/etc/nsswitch.conf", "/etc/hosts", "/etc/localtime",
]
# Directories that must never be exposed, even via extra binds.
_FORBIDDEN_PREFIXES = ("/proc", "/sys", "/dev", "/run", "/var/run", "/etc/secrets", "/root", "/home")
PROXY_URL = "http://127.0.0.1:3128"
MAX_OUTPUT = 64 * 1024
MAX_HEADER = 8 * 1024
MAX_TUNNELS = 32

_available: Optional[bool] = None


def is_public_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return addr.is_global and not addr.is_multicast


def parse_hosts(raw: str) -> frozenset[str]:
    hosts = set()
    for h in (raw or "").split(","):
        h = h.strip().lower().rstrip(".")
        if h and "*" not in h and "/" not in h and ":" not in h:
            hosts.add(h)
    return frozenset(hosts)


def _minimal_host_env() -> dict:
    return {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8"}


def available() -> bool:
    """True if namespaces can be created here (cached). Fail closed otherwise."""
    global _available
    if _available is None:
        unshare = shutil.which("unshare")
        if not unshare:
            _available = False
        else:
            try:
                r = subprocess.run([unshare, *UNSHARE_ARGS, "true"], env=_minimal_host_env(),
                                   capture_output=True, timeout=10)
                _available = r.returncode == 0
            except (OSError, subprocess.SubprocessError):
                _available = False
        if not _available:
            logger.warning("agent sandbox unavailable: unprivileged namespaces not permitted")
    return _available


# ── Egress proxy (host side) ─────────────────────────────────────────────────

class EgressProxy:
    """CONNECT-only proxy on a Unix socket with a hostname allowlist."""

    def __init__(self, allowed_hosts, allowed_ports=(443,)):
        self.allowed_hosts = frozenset(h.lower() for h in allowed_hosts)
        self.allowed_ports = tuple(allowed_ports)
        self.denied: list[str] = []
        self.allowed: list[str] = []
        self._server = None
        self._sem = asyncio.Semaphore(MAX_TUNNELS)

    async def start(self, path: str) -> None:
        self._server = await asyncio.start_unix_server(self._handle, path=path)

    async def close(self) -> None:
        if self._server:
            self._server.close()
            await self._server.wait_closed()

    async def resolve(self, host: str, port: int) -> list[str]:
        infos = await asyncio.get_running_loop().getaddrinfo(host, port, type=1)
        return [i[4][0] for i in infos]

    def check(self, host: str, port: int) -> Optional[str]:
        if host not in self.allowed_hosts:
            return "host not allowed"
        if port not in self.allowed_ports:
            return "port not allowed"
        return None

    async def _handle(self, reader, writer):
        async with self._sem:
            try:
                head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 10)
            except (asyncio.TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, OSError):
                writer.close()
                return
            if len(head) > MAX_HEADER:
                return await self._deny(writer, "?", "request too large")
            line = head.split(b"\r\n", 1)[0].decode("latin-1")
            parts = line.split()
            if len(parts) != 3 or parts[0].upper() != "CONNECT":
                return await self._deny(writer, "?", "only CONNECT is allowed", status=405)
            host, _, port_s = parts[1].rpartition(":")
            host = host.strip("[]").lower().rstrip(".")
            try:
                port = int(port_s)
            except ValueError:
                return await self._deny(writer, host, "bad port")
            reason = self.check(host, port)
            if reason:
                return await self._deny(writer, host, reason)
            try:
                addrs = await asyncio.wait_for(self.resolve(host, port), 10)
            except (OSError, asyncio.TimeoutError):
                return await self._deny(writer, host, "resolution failed", status=502)
            if not addrs or not all(is_public_ip(a) for a in addrs):
                return await self._deny(writer, host, "resolves to a non-public address")
            try:
                ur, uw = await asyncio.wait_for(asyncio.open_connection(addrs[0], port), 15)
            except (OSError, asyncio.TimeoutError):
                return await self._deny(writer, host, "upstream connect failed", status=502)
            self.allowed.append(host)
            writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await writer.drain()
            await asyncio.gather(_pipe(reader, uw), _pipe(ur, writer))

    async def _deny(self, writer, host: str, reason: str, status: int = 403):
        self.denied.append(host)
        logger.warning("sandbox egress denied: %s (%s)", host[:100], reason)
        try:
            writer.write(f"HTTP/1.1 {status} Forbidden\r\nContent-Length: 0\r\n\r\n".encode())
            await writer.drain()
        except OSError:
            pass
        writer.close()


async def _pipe(r, w):
    try:
        while data := await r.read(65536):
            w.write(data)
            await w.drain()
    except (ConnectionError, OSError):
        pass
    finally:
        w.close()


# ── Runner ───────────────────────────────────────────────────────────────────

def _ro_binds(extra: list[str]) -> list[str]:
    binds = list(RO_SYSTEM_PATHS)
    for p in extra:
        p = os.path.realpath(p)
        if p == "/" or any(p == f or p.startswith(f + "/") for f in _FORBIDDEN_PREFIXES):
            raise ValueError(f"refusing to expose {p} in the sandbox")
        if p not in binds:
            binds.append(p)
    return binds


def agent_env(extra: Optional[dict] = None) -> dict:
    """The complete environment an agent gets. Never derived from os.environ."""
    env = {
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "HOME": "/home/agent", "TMPDIR": "/tmp", "LANG": "C.UTF-8", "CI": "1",
        "HTTPS_PROXY": PROXY_URL, "HTTP_PROXY": PROXY_URL,
        "https_proxy": PROXY_URL, "http_proxy": PROXY_URL, "NO_PROXY": "", "no_proxy": "",
        "npm_config_cache": "/home/agent/.npm", "npm_config_update_notifier": "false",
        "PIP_DISABLE_PIP_VERSION_CHECK": "1",
    }
    env.update(extra or {})
    return env


async def run_sandboxed(
    argv: list[str],
    *,
    work_dir: str,
    allowed_hosts,
    env: Optional[dict] = None,
    timeout: float = 600,
    extra_ro_binds: Optional[list[str]] = None,
    tmp_mb: int = 512,
    proxy: Optional[EgressProxy] = None,
) -> tuple[int, str, str]:
    """Run argv inside the sandbox with work_dir mounted read-write at /work.

    Returns (exit_code, stdout, stderr), output truncated. Raises
    RuntimeError if the sandbox is unavailable.
    """
    if not available():
        raise RuntimeError("agent sandbox unavailable on this server")
    base = os.path.join(tempfile.gettempdir(), f"meisentis_sandbox_{uuid.uuid4().hex}")
    dirs = {k: os.path.join(base, k) for k in ("root", "home", "egress")}
    for d in dirs.values():
        os.makedirs(d, mode=0o700)
    proxy = proxy or EgressProxy(allowed_hosts)
    sock = os.path.join(dirs["egress"], "proxy.sock")
    cfg = {
        "root": dirs["root"], "work": os.path.realpath(work_dir), "home": dirs["home"],
        "egress_dir": dirs["egress"], "ro_binds": _ro_binds(extra_ro_binds or []),
        "tmp_mb": int(tmp_mb), "argv": list(argv), "env": agent_env(env),
    }
    cfg_path = os.path.join(base, "config.json")
    with open(cfg_path, "w") as f:
        json.dump(cfg, f)

    await proxy.start(sock)
    proc = None
    try:
        proc = await asyncio.create_subprocess_exec(
            shutil.which("unshare"), *UNSHARE_ARGS, sys.executable, "-I", "-S", INIT_SCRIPT, cfg_path,
            env=_minimal_host_env(), stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            start_new_session=True,
        )
        try:
            out, err = await asyncio.wait_for(proc.communicate(), timeout)
        except asyncio.TimeoutError:
            _kill(proc)
            await proc.wait()
            logger.warning("sandboxed agent timed out after %ss", timeout)
            return 124, "", "sandbox: timed out"
        return (proc.returncode,
                out[-MAX_OUTPUT:].decode("utf-8", "replace"),
                err[-MAX_OUTPUT:].decode("utf-8", "replace"))
    finally:
        if proc and proc.returncode is None:
            _kill(proc)
        await proxy.close()
        shutil.rmtree(base, ignore_errors=True)


def _kill(proc) -> None:
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass
