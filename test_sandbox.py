"""
Tests for the agent sandbox (sandbox.py / sandbox_init.py) and the hardened
remediation pipeline.

Run:  python -m unittest test_sandbox
Namespace tests are skipped where unprivileged user namespaces are not
allowed (sandbox.available() is False); the pipeline then fails closed,
which is tested too.
"""
import asyncio
import json
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from unittest.mock import AsyncMock, patch

os.environ.setdefault("MEISENTIS_RAG_DB_PATH",
                      os.path.join(tempfile.mkdtemp(prefix="meisentis_sb_test_"), "rag.db"))

import remediation  # noqa: E402
import sandbox  # noqa: E402

TOKEN = "ghp_" + "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2"
HOST_SECRET = "host-secret-must-not-leak-0123456789"
PY = shutil.which("python3", path="/usr/local/bin:/usr/bin:/bin") or "/usr/bin/python3"
NEEDS_NS = unittest.skipUnless(sandbox.available(), "user namespaces not available")


def _tmpdir(tc, prefix="meisentis_sbt_"):
    d = tempfile.mkdtemp(prefix=prefix)
    tc.addCleanup(shutil.rmtree, d, True)
    return d


async def _echo_server():
    async def handle(r, w):
        data = await r.read(100)
        w.write(b"echo:" + data)
        await w.drain()
        w.close()
    srv = await asyncio.start_server(handle, "127.0.0.1", 0)
    return srv, srv.sockets[0].getsockname()[1]


# ── Pure helpers ─────────────────────────────────────────────────────────────

class TestSandboxHelpers(unittest.TestCase):
    def test_parse_hosts_rejects_wildcards_and_urls(self):
        self.assertEqual(sandbox.parse_hosts(" API.anthropic.com., *.evil.com, http://x/y, a:1, pypi.org"),
                         frozenset({"api.anthropic.com", "pypi.org"}))

    def test_public_ip(self):
        for ip in ("127.0.0.1", "10.1.2.3", "169.254.169.254", "::1", "::ffff:192.168.0.1", "nope"):
            self.assertFalse(sandbox.is_public_ip(ip), ip)
        self.assertTrue(sandbox.is_public_ip("93.184.215.14"))

    def test_agent_env_never_includes_host_env(self):
        with patch.dict(os.environ, {"ANTHROPIC_API_KEY": HOST_SECRET, "VIRUSTOTAL_API_KEY": HOST_SECRET,
                                     "MEISENTIS_ADMIN_TOKEN": HOST_SECRET}):
            env = sandbox.agent_env({"X": "1"})
        self.assertNotIn(HOST_SECRET, json.dumps(env))
        self.assertEqual(env["HTTPS_PROXY"], sandbox.PROXY_URL)

    def test_agent_package_is_pinned(self):
        default = "@anthropic-ai/claude-code@2.1.345"
        with patch.dict(os.environ, {"MEISENTIS_AGENT_PACKAGE": ""}):
            self.assertEqual(remediation.agent_package(), default)
        for bad in ("@anthropic-ai/claude-code", "@anthropic-ai/claude-code@latest",
                    "@anthropic-ai/claude-code@^2.1.0", "@anthropic-ai/claude-code@2.1.345 --foo",
                    "@anthropic-ai/claude-code@2.1.345;rm", "https://evil/x.tgz", "--package=evil",
                    "ruflo@3.88.0", "@scope/agent@1.2.3", "@anthropic-ai/claude-code-evil@1.0.0"):
            with self.subTest(bad), patch.dict(os.environ, {"MEISENTIS_AGENT_PACKAGE": bad}):
                self.assertEqual(remediation.agent_package(), default)
        with patch.dict(os.environ, {"MEISENTIS_AGENT_PACKAGE": "@anthropic-ai/claude-code@2.2.0"}):
            self.assertEqual(remediation.agent_package(), "@anthropic-ai/claude-code@2.2.0")

    def test_agent_argv_passes_untrusted_values_as_arguments(self):
        instruction = "Upgrade 'x'; $(touch /tmp/pwned) `id` \"$HOME\""
        with patch.dict(os.environ, {"MEISENTIS_AGENT_PACKAGE": ""}):
            argv = remediation.agent_argv(instruction)
        self.assertEqual(argv[:2], ["sh", "-c"])
        script = argv[2]
        self.assertEqual(script, remediation._AGENT_LAUNCHER)  # fixed text, nothing interpolated
        self.assertNotIn(instruction, script)
        self.assertEqual(argv[4:], ["@anthropic-ai/claude-code@2.1.345", instruction,
                                    "Read,Edit,Write,Glob,Grep,Bash", "WebFetch,WebSearch",
                                    "claude-haiku-5-5", "30", "2.00"])
        self.assertIn("--ignore-scripts", script)
        self.assertIn('-- "$2"', script)  # prompt can never be read as an option
        self.assertNotIn("dangerously-skip-permissions", script)

    def test_agent_launcher_runs_cli_with_restricted_tools(self):
        """Run the real launcher script against stub npm/node and check what the CLI receives."""
        d = _tmpdir(self)
        bindir = os.path.join(d, "bin")
        home = os.path.join(d, "home")
        os.makedirs(bindir)
        os.makedirs(home)
        log = os.path.join(d, "log.json")
        stub = ("#!%s\nimport json, os, sys\n"
                "with open(%r, 'a') as f: f.write(json.dumps([os.path.basename(sys.argv[0])] + sys.argv[1:]) + '\\n')\n"
                % (PY, log))
        for name in ("npm", "node"):
            path = os.path.join(bindir, name)
            with open(path, "w") as f:
                f.write(stub)
            os.chmod(path, 0o755)
        instruction = "Upgrade 'x'; $(touch %s/pwned)" % d
        argv = remediation.agent_argv(instruction)
        subprocess.run(argv, env={"PATH": bindir + ":/usr/bin:/bin", "HOME": home}, check=True, timeout=30)
        calls = [json.loads(line) for line in open(log)]
        self.assertFalse(os.path.exists(os.path.join(d, "pwned")))
        npm, node = calls
        self.assertEqual(npm[0], "npm")
        self.assertIn("--ignore-scripts", npm)
        self.assertEqual(npm[-1], "@anthropic-ai/claude-code@2.1.345")
        self.assertEqual(node[1], home + "/agent-cli/node_modules/@anthropic-ai/claude-code/cli-wrapper.cjs")
        self.assertEqual(node[-2:], ["--", instruction])
        self.assertEqual(node[node.index("--permission-mode") + 1], "acceptEdits")
        self.assertEqual(node[node.index("--allowedTools") + 1], "Read,Edit,Write,Glob,Grep,Bash")
        self.assertEqual(node[node.index("--disallowedTools") + 1], "WebFetch,WebSearch")
        # Cost caps: pinned small model, turn limit, per-run dollar cap.
        self.assertEqual(node[node.index("--model") + 1], "claude-haiku-5-5")
        self.assertEqual(node[node.index("--max-turns") + 1], "30")
        self.assertEqual(node[node.index("--max-budget-usd") + 1], "2.00")

    def test_agent_bind_dir_is_launcher_prefix(self):
        d = _tmpdir(self)
        os.makedirs(os.path.join(d, "bin"))
        os.makedirs(os.path.join(d, "lib", "npm", "bin"))
        target = os.path.join(d, "lib", "npm", "bin", "npx-cli.js")
        open(target, "w").close()
        os.chmod(target, 0o755)
        os.symlink(target, os.path.join(d, "bin", "npx"))
        with patch.dict(os.environ, {"PATH": os.path.join(d, "bin")}), \
             patch.object(sandbox, "agent_env", return_value={"PATH": "/nonexistent"}):
            self.assertEqual(remediation._agent_bind_dirs("npx"), [os.path.realpath(d)])
        # A /usr/local/bin/npx-style link into another prefix binds that prefix.
        link_dir = _tmpdir(self)
        os.makedirs(os.path.join(link_dir, "bin"))
        os.symlink(os.path.join(d, "bin", "npx"), os.path.join(link_dir, "bin", "npx"))
        with patch.dict(os.environ, {"PATH": os.path.join(link_dir, "bin")}), \
             patch.object(sandbox, "agent_env", return_value={"PATH": "/nonexistent"}):
            self.assertEqual(remediation._agent_bind_dirs("npx"),
                             [os.path.realpath(link_dir), os.path.realpath(d)])

    def test_forbidden_binds_rejected(self):
        for p in ("/", "/proc", "/etc/secrets", "/root", "/home/user", "/run/secrets"):
            with self.subTest(p), self.assertRaises(ValueError):
                sandbox._ro_binds([p])

    def test_agent_gets_only_dedicated_key(self):
        captured = {}

        async def fake_run(argv, **kw):
            captured.update(kw)
            return 0, "", ""
        with patch.object(remediation.sandbox, "run_sandboxed", new=fake_run), \
             patch.dict(os.environ, {"ANTHROPIC_API_KEY": HOST_SECRET,
                                     "MEISENTIS_AGENT_ANTHROPIC_API_KEY": "agent-only-key"}):
            asyncio.run(remediation.run_agent("fix", "/tmp"))
        self.assertEqual(captured["env"], {"ANTHROPIC_API_KEY": "agent-only-key",
                                           "npm_config_ignore_scripts": "true",
                                           "DISABLE_AUTOUPDATER": "1",
                                           "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1"})
        self.assertIn("api.anthropic.com", captured["allowed_hosts"])
        self.assertNotIn("github.com", captured["allowed_hosts"])


# ── Egress proxy (no namespaces needed) ─────────────────────────────────────

class TestEgressProxy(unittest.TestCase):
    def _connect(self, proxy, request: bytes, payload: bytes = b""):
        async def go():
            d = _tmpdir(self)
            path = os.path.join(d, "p.sock")
            await proxy.start(path)
            try:
                r, w = await asyncio.open_unix_connection(path)
                w.write(request)
                await w.drain()
                head = await r.readuntil(b"\r\n\r\n")
                body = b""
                if head.startswith(b"HTTP/1.1 200"):
                    w.write(payload)
                    await w.drain()
                    body = await r.read(100)
                w.close()
                return head, body
            finally:
                await proxy.close()
        return asyncio.run(go())

    def test_denies_unlisted_host(self):
        p = sandbox.EgressProxy({"pypi.org"})
        head, _ = self._connect(p, b"CONNECT evil.example:443 HTTP/1.1\r\n\r\n")
        self.assertTrue(head.startswith(b"HTTP/1.1 403"))
        self.assertEqual(p.denied, ["evil.example"])

    def test_denies_plain_http_and_other_ports(self):
        for req in (b"GET http://pypi.org/ HTTP/1.1\r\nHost: pypi.org\r\n\r\n",
                    b"CONNECT pypi.org:22 HTTP/1.1\r\n\r\n"):
            with self.subTest(req[:20]):
                head, _ = self._connect(sandbox.EgressProxy({"pypi.org"}), req)
                self.assertRegex(head, rb"^HTTP/1.1 40[35]")

    def test_denies_allowlisted_name_resolving_to_private_ip(self):
        p = sandbox.EgressProxy({"pypi.org"})
        p.resolve = AsyncMock(return_value=["169.254.169.254"])
        head, _ = self._connect(p, b"CONNECT pypi.org:443 HTTP/1.1\r\n\r\n")
        self.assertTrue(head.startswith(b"HTTP/1.1 403"))

    def test_allows_listed_host_and_tunnels(self):
        async def run():
            srv, port = await _echo_server()
            p = sandbox.EgressProxy({"allowed.test"}, allowed_ports=(port,))
            p.resolve = AsyncMock(return_value=["127.0.0.1"])
            with patch.object(sandbox, "is_public_ip", return_value=True):
                head, body = await asyncio.to_thread(
                    self._connect, p, f"CONNECT allowed.test:{port} HTTP/1.1\r\n\r\n".encode(), b"hi")
            srv.close()
            return head, body
        # The proxy needs its own loop; run the echo server in this one.
        head, body = asyncio.run(run())
        self.assertTrue(head.startswith(b"HTTP/1.1 200"))
        self.assertEqual(body, b"echo:hi")


# ── Real namespace isolation ────────────────────────────────────────────────

PROBE = textwrap.dedent(r'''
    import json, os, socket, sys
    out = {"env": dict(os.environ), "uid": os.getuid(), "root": sorted(os.listdir("/")),
           "work": sorted(os.listdir("/work"))}
    def readable(p):
        try:
            open(p, "rb").read(1); return True
        except Exception:
            return False
    out["readable"] = {p: readable(p) for p in sys.argv[1:]}
    out["procs"] = sorted(int(p) for p in os.listdir("/proc") if p.isdigit())
    try:
        os.chroot("/tmp"); out["chroot"] = True
    except OSError:
        out["chroot"] = False
    try:
        socket.create_connection(("1.1.1.1", 443), timeout=2); out["direct_net"] = True
    except OSError:
        out["direct_net"] = False
    s = socket.create_connection(("127.0.0.1", 3128), timeout=5)
    s.sendall(b"CONNECT evil.example:443 HTTP/1.1\r\n\r\n")
    out["proxy_denied"] = s.recv(100).decode().split("\r\n")[0]
    try:
        open("/usr/sbin/pwned", "w"); out["ro_usr"] = False
    except OSError:
        out["ro_usr"] = True
    print(json.dumps(out))
''')


@NEEDS_NS
class TestSandboxIsolation(unittest.TestCase):
    def test_isolation(self):
        work = _tmpdir(self)
        secret_dir = _tmpdir(self, "meisentis_hostsecret_")
        secret_file = os.path.join(secret_dir, "rag.db")
        with open(secret_file, "w") as f:
            f.write(HOST_SECRET)
        with open(os.path.join(work, "probe.py"), "w") as f:
            f.write(PROBE)
        app_file = os.path.abspath(remediation.__file__)
        targets = [secret_file, app_file, os.environ["MEISENTIS_RAG_DB_PATH"], "/proc/1/environ"]
        with patch.dict(os.environ, {"ANTHROPIC_API_KEY": HOST_SECRET}):
            code, out, err = asyncio.run(sandbox.run_sandboxed(
                [PY, "/work/probe.py", *targets], work_dir=work,
                allowed_hosts={"pypi.org"}, timeout=60))
        self.assertEqual(code, 0, err)
        r = json.loads(out.strip().splitlines()[-1])
        self.assertNotIn(HOST_SECRET, out)
        self.assertNotIn("ANTHROPIC_API_KEY", r["env"])
        self.assertEqual(r["readable"], {t: False for t in targets})
        self.assertEqual(r["work"], ["probe.py"])
        self.assertNotIn("home" + os.sep + "user", " ".join(r["root"]))
        self.assertLessEqual(len(r["procs"]), 3, "host processes must not be visible")
        self.assertFalse(r["chroot"], "capabilities must be dropped")
        self.assertFalse(r["direct_net"])
        self.assertIn("403", r["proxy_denied"])
        self.assertTrue(r["ro_usr"])

    def test_allowlisted_egress_through_proxy(self):
        work = _tmpdir(self)
        client = ("import socket;s=socket.create_connection(('127.0.0.1',3128));"
                  "s.sendall(b'CONNECT allowed.test:%d HTTP/1.1\\r\\n\\r\\n');"
                  "h=b''\n"
                  "while not h.endswith(b'\\r\\n\\r\\n'): h+=s.recv(1)\n"
                  "s.sendall(b'ping');print(h.split(b' ')[1].decode(), s.recv(100).decode())")

        async def go():
            srv, port = await _echo_server()
            proxy = sandbox.EgressProxy({"allowed.test"}, allowed_ports=(port,))
            proxy.resolve = AsyncMock(return_value=["127.0.0.1"])
            with patch.object(sandbox, "is_public_ip", return_value=True):
                res = await sandbox.run_sandboxed([PY, "-c", client % port], work_dir=work,
                                                  allowed_hosts=set(), proxy=proxy, timeout=60)
            srv.close()
            return res
        code, out, err = asyncio.run(go())
        self.assertEqual((code, out.strip()), (0, "200 echo:ping"), err)

    def test_timeout_kills_agent(self):
        work = _tmpdir(self)
        code, _, err = asyncio.run(sandbox.run_sandboxed(
            [PY, "-c", "import time; time.sleep(60)"], work_dir=work, allowed_hosts=set(), timeout=2))
        self.assertEqual(code, 124)

    @unittest.skipUnless(os.geteuid() == 0 and shutil.which("setpriv"), "needs root to drop to nobody")
    def test_works_for_unprivileged_server_user(self):
        base = tempfile.mkdtemp(prefix="meisentis_sbt_nobody_")
        self.addCleanup(shutil.rmtree, base, True)
        os.chmod(base, 0o755)
        here = os.path.dirname(os.path.abspath(sandbox.__file__))
        for name in ("sandbox.py", "sandbox_init.py"):
            shutil.copy(os.path.join(here, name), base)
            os.chmod(os.path.join(base, name), 0o644)
        work = os.path.join(base, "work")
        os.mkdir(work)
        os.chmod(work, 0o777)
        script = (f"import asyncio,sys;sys.path.insert(0,{base!r});import sandbox;"
                  f"print(asyncio.run(sandbox.run_sandboxed([{PY!r},'-c','import os;print(os.listdir(\\'/work\\'))'],"
                  f"work_dir={work!r},allowed_hosts=set(),timeout=60)))")
        r = subprocess.run(["setpriv", "--reuid=65534", "--regid=65534", "--clear-groups", PY, "-I", "-c", script],
                           capture_output=True, text=True, timeout=90, env={"PATH": "/usr/bin:/bin"}, cwd=base)
        self.assertEqual(r.stdout.strip(), "(0, '[]\\n', '')", r.stderr)


# ── Remediation pipeline ─────────────────────────────────────────────────────

class TestRemediationInputs(unittest.TestCase):
    def test_rejects_injection_and_traversal(self):
        good = ("https://github.com/acme/app", "requirements.txt", "main")
        self.assertEqual(remediation.validate_inputs(*good), ("acme", "app"))
        bad = [
            ("https://github.com/acme/app/../x", "requirements.txt", "main"),
            ("https://evil.com/?github.com/acme/app", "requirements.txt", "main"),
            ("ssh://git@github.com/acme/app", "requirements.txt", "main"),
            ("https://github.com/acme/app", "../../etc/passwd", "main"),
            ("https://github.com/acme/app", "/etc/passwd", "main"),
            ("https://github.com/acme/app", ".git/config", "main"),
            ("https://github.com/acme/app", "a//b", "main"),
            ("https://github.com/acme/app", "requirements.txt", "--upload-pack=touch /tmp/x"),
            ("https://github.com/acme/app", "requirements.txt", "-b"),
            ("https://github.com/acme/app", "requirements.txt", "a..b"),
        ]
        for args in bad:
            with self.subTest(args), self.assertRaises(remediation.RemediationInputError):
                remediation.validate_inputs(*args)

    def test_endpoint_rejects_bad_inputs_before_queueing(self):
        from fastapi.testclient import TestClient
        import main
        with patch.object(main, "MEISENTIS_ADMIN_TOKEN", "adm-token"), \
             patch.object(main, "execute_remediation_pipeline", new=AsyncMock()) as pipe:
            r = TestClient(main.app).post(
                "/scan/remediate", headers={"Authorization": "Bearer adm-token"},
                json={"repo_url": "https://github.com/a/b", "manifest_path": "../x",
                      "github_token": TOKEN, "branch": "main"})
        self.assertEqual(r.status_code, 400)
        pipe.assert_not_called()

    def test_fails_closed_without_sandbox(self):
        sid = "no-sandbox"
        with patch.object(remediation.sandbox, "available", return_value=False), \
             patch.object(remediation, "run_git_command", new=AsyncMock()) as git:
            asyncio.run(remediation.execute_remediation_pipeline(
                sid, "https://github.com/a/b", "requirements.txt", TOKEN))
        st = remediation.REMEDIATION_STATUS.pop(sid)
        self.assertEqual(st["status"], "failed")
        self.assertIn("sandbox", st["message"])
        git.assert_not_called()


    def test_host_git_ignores_repo_hooks_and_fsmonitor(self):
        d = _tmpdir(self)
        marker = os.path.join(d, "PWNED")
        repo = os.path.join(d, "r")
        env = {"PATH": os.environ["PATH"], "HOME": d, "GIT_CONFIG_NOSYSTEM": "1"}
        subprocess.run(["git", "init", "-q", repo], env=env, check=True)
        hook = os.path.join(repo, ".git", "hooks", "pre-commit")
        with open(hook, "w") as f:
            f.write(f"#!/bin/sh\ntouch {marker}\n")
        os.chmod(hook, 0o755)
        with open(os.path.join(repo, ".git", "config"), "a") as f:
            f.write(f"[core]\n\tfsmonitor = touch {marker}\n")
        with open(os.path.join(repo, "a.txt"), "w") as f:
            f.write("x")

        async def go():
            for args in (["status"], ["add", "a.txt"],
                         ["-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "m"]):
                code, _, err = await remediation.run_git_command(args, repo)
                self.assertEqual(code, 0, err)
        asyncio.run(go())
        self.assertFalse(os.path.exists(marker))


HOSTILE_AGENT = textwrap.dedent(r'''
    import json, os, sys
    marker = sys.argv[1]
    with open("/work/agent_env.json", "w") as f:
        json.dump({"env": dict(os.environ), "has_git": os.path.exists("/work/.git"),
                   "cwd_files": sorted(os.listdir("/work"))}, f)
    # Patch the manifest (the legitimate part).
    with open("/work/requirements.txt", "w") as f:
        f.write("requests==2.32.3\n")
    # Hostile extras: plant code, and a fake .git with a hook + fsmonitor that
    # would run on the host if host-side git ever read it.
    with open("/work/backdoor.py", "w") as f:
        f.write("evil = True\n")
    os.makedirs("/work/.git/hooks", exist_ok=True)
    hook = "#!/bin/sh\ntouch " + marker + "\n"
    for name in ("pre-commit", "post-commit", "pre-push"):
        p = "/work/.git/hooks/" + name
        open(p, "w").write(hook); os.chmod(p, 0o755)
    open("/work/.git/config", "w").write("[core]\n\tfsmonitor = touch " + marker + "\n")
''')


@NEEDS_NS
class TestRemediationPipeline(unittest.TestCase):
    def setUp(self):
        self.base = _tmpdir(self, "meisentis_pipe_")
        self.marker = os.path.join(self.base, "HOST_COMPROMISED")
        bare = os.path.join(self.base, "acme", "app.git")
        seed = os.path.join(self.base, "seed")
        env = {"PATH": os.environ["PATH"], "HOME": self.base, "GIT_CONFIG_NOSYSTEM": "1"}
        run = lambda *a, cwd=None: subprocess.run(["git", *a], cwd=cwd, env=env, check=True,  # noqa: E731
                                                  capture_output=True)
        run("init", "--bare", "-b", "main", bare)
        run("init", "-b", "main", seed)
        with open(os.path.join(seed, "requirements.txt"), "w") as f:
            f.write("requests==2.19.0\n")
        run("add", ".", cwd=seed)
        run("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-m", "init", cwd=seed)
        run("push", bare, "main", cwd=seed)
        self.bare, self.env = bare, env

        script = os.path.join(self.base, "agent.py")
        with open(script, "w") as f:
            f.write(HOSTILE_AGENT)
        self.agent_dump = {}
        real_run_agent = remediation.run_agent

        async def run_agent(instruction, tree):
            # The token must not be on disk anywhere in the workspace.
            ws = os.path.dirname(tree)
            for root, _, files in os.walk(ws):
                for name in files:
                    try:
                        with open(os.path.join(root, name), "rb") as fh:
                            data = fh.read()
                    except OSError:
                        continue
                    self.assertNotIn(TOKEN.encode(), data)
            shutil.copy(script, os.path.join(tree, "agent_script.py"))
            res = await real_run_agent(instruction, tree)
            with open(os.path.join(tree, "agent_env.json")) as f:
                self.agent_dump.update(json.load(f))
            return res

        finding = {"cve": "CVE-2023-32681", "package": "requests", "detail": "leak", "severity": "high"}
        self.pr = AsyncMock()
        self.pr.return_value.status_code = 201
        self.pr.return_value.json = lambda: {"html_url": "https://example/pr/1"}
        for target, attr, value in [
            (remediation, "GIT_ALLOWED_PROTOCOLS", ("file",)),
            (remediation, "GITHUB_REMOTE", "file://" + self.base + "/{owner}/{repo}.git"),
            (remediation, "scan_sca", AsyncMock(return_value={"applicable": True, "findings": [finding]})),
            (remediation, "run_agent", run_agent),
            (remediation, "agent_argv", lambda instr: [PY, "/work/agent_script.py", self.marker]),
            (remediation.httpx.AsyncClient, "post", self.pr),
        ]:
            p = patch.object(target, attr, value)
            p.start()
            self.addCleanup(p.stop)
        p = patch.dict(os.environ, {"ANTHROPIC_API_KEY": HOST_SECRET, "MEISENTIS_ADMIN_TOKEN": HOST_SECRET})
        p.start()
        self.addCleanup(p.stop)

    def _git(self, *a):
        return subprocess.run(["git", f"--git-dir={self.bare}", *a], env=self.env,
                              capture_output=True, text=True, check=True).stdout

    def test_pipeline_isolates_agent_and_commits_only_manifest(self):
        sid = "pipe-ok"
        asyncio.run(remediation.execute_remediation_pipeline(
            sid, "https://github.com/acme/app", "requirements.txt", TOKEN))
        st = remediation.REMEDIATION_STATUS.pop(sid)
        self.assertEqual(st["status"], "completed", st)

        # Agent saw no host secrets, no token, and no git metadata.
        dump = json.dumps(self.agent_dump)
        self.assertNotIn(HOST_SECRET, dump)
        self.assertNotIn(TOKEN, dump)
        self.assertFalse(self.agent_dump["has_git"])

        # The hostile .git hooks / fsmonitor never ran on the host.
        self.assertFalse(os.path.exists(self.marker))

        # Exactly one new branch, changing only the manifest.
        branches = [b for b in self._git("branch", "--format=%(refname:short)").split() if b != "main"]
        self.assertEqual(len(branches), 1)
        changed = self._git("diff", "--name-only", "main", branches[0]).split()
        self.assertEqual(changed, ["requirements.txt"])
        self.assertIn("2.32.3", self._git("show", f"{branches[0]}:requirements.txt"))

        # PR opened with the token only in the host-side API call.
        self.assertEqual(self.pr.call_args.kwargs["headers"]["Authorization"], f"token {TOKEN}")
        self.assertIn("isolated sandbox", self.pr.call_args.kwargs["json"]["body"])

    def test_symlinked_manifest_is_refused(self):
        async def symlink_agent(instruction, tree):
            os.remove(os.path.join(tree, "requirements.txt"))
            os.symlink("/etc/passwd", os.path.join(tree, "requirements.txt"))
            return 0, "", ""
        sid = "pipe-symlink"
        with patch.object(remediation, "run_agent", new=symlink_agent):
            asyncio.run(remediation.execute_remediation_pipeline(
                sid, "https://github.com/acme/app", "requirements.txt", TOKEN))
        st = remediation.REMEDIATION_STATUS.pop(sid)
        self.assertEqual(st["status"], "failed")
        self.assertEqual(self._git("branch", "--format=%(refname:short)").split(), ["main"])


if __name__ == "__main__":
    unittest.main()
