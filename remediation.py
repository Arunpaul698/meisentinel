import os
import re
import base64
import shutil
import stat
import tempfile
import uuid
import logging
import asyncio
import traceback
import httpx
from typing import Optional

import sandbox
from sca import scan_sca

# Set up logging
logger = logging.getLogger("meisentis.remediation")
logger.setLevel(logging.INFO)

# Hosts the sandboxed agent may reach (TLS only). Override with
# MEISENTIS_AGENT_EGRESS_HOSTS (comma-separated, exact names, no wildcards).
DEFAULT_AGENT_EGRESS_HOSTS = "api.anthropic.com,registry.npmjs.org,pypi.org,files.pythonhosted.org"

# A global dictionary to track session statuses in-memory
REMEDIATION_STATUS = {}

# Credentials embedded in URLs (e.g. https://x-access-token:<PAT>@github.com/...)
_CRED_URL_RE = re.compile(r"(https?://)[^/\s@]+@")
# Well-known GitHub token formats
_GH_TOKEN_RE = re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")


def redact_secrets(text, *secrets: str) -> str:
    """Strip credentials from text before it is logged or returned to a client.

    git echoes the authenticated remote URL in many error messages, so any
    stderr/exception text from the pipeline must pass through here.
    """
    text = str(text)
    for secret in secrets:
        if secret:
            text = text.replace(secret, "***")
    text = _CRED_URL_RE.sub(r"\1***@", text)
    return _GH_TOKEN_RE.sub("***", text)


_OWNER_RE = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})"
_REPO_RE = r"[A-Za-z0-9._-]{1,100}"
_REPO_URL_RE = re.compile(rf"^https://github\.com/({_OWNER_RE})/({_REPO_RE}?)(?:\.git)?/?$")
_BRANCH_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,99}$")
_MAX_MANIFEST_BYTES = 1024 * 1024

# Only https remotes for the real pipeline; tests may widen this.
GIT_ALLOWED_PROTOCOLS = ("https",)
GITHUB_REMOTE = "https://github.com/{owner}/{repo}.git"


class RemediationInputError(ValueError):
    pass


def parse_github_nwo(repo_url: str) -> Optional[tuple[str, str]]:
    """Extract (owner, repo) from a plain https://github.com/<owner>/<repo> URL."""
    m = _REPO_URL_RE.match((repo_url or "").strip())
    if not m or m.group(2) in (".", ".."):
        return None
    return m.group(1), m.group(2)


def validate_inputs(repo_url: str, manifest_path: str, branch: str) -> tuple[str, str]:
    """Reject anything that could inject git options or escape the checkout."""
    nwo = parse_github_nwo(repo_url)
    if not nwo:
        raise RemediationInputError("repo_url must be https://github.com/<owner>/<repo>")
    b = branch or ""
    if (not _BRANCH_RE.match(b) or ".." in b or "//" in b or b.endswith((".lock", "/", "."))
            or "@{" in b):
        raise RemediationInputError("invalid branch name")
    mp = manifest_path or ""
    parts = mp.split("/")
    if (not mp or mp.startswith("/") or "\\" in mp or "\x00" in mp or len(mp) > 300
            or any(p in ("", ".", "..") for p in parts) or parts[0] == ".git"):
        raise RemediationInputError("manifest_path must be a relative path inside the repository")
    return nwo


def _git_env(home: str, token: Optional[str] = None) -> dict:
    """Minimal env for host-side git; the token travels only as an env-config header."""
    env = {
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "HOME": home, "LANG": "C.UTF-8",
        "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_TERMINAL_PROMPT": "0", "GIT_ASKPASS": "/bin/false", "SSH_ASKPASS": "/bin/false",
    }
    if token:
        basic = base64.b64encode(f"x-access-token:{token}".encode()).decode()
        env.update({"GIT_CONFIG_COUNT": "1",
                    "GIT_CONFIG_KEY_0": "http.https://github.com/.extraheader",
                    "GIT_CONFIG_VALUE_0": f"AUTHORIZATION: basic {basic}"})
    return env


def _git_hardening() -> list[str]:
    """-c options that neutralise repo-controlled config, hooks and helpers."""
    opts = ["-c", "core.hooksPath=" + os.devnull, "-c", "core.fsmonitor=false",
            "-c", "core.sshCommand=/bin/false", "-c", "credential.helper=",
            "-c", "protocol.allow=never", "-c", "submodule.recurse=false"]
    for proto in GIT_ALLOWED_PROTOCOLS:
        opts += ["-c", f"protocol.{proto}.allow=always"]
    return opts


async def run_git_command(args: list[str], cwd: str, env: Optional[dict] = None) -> tuple[int, str, str]:
    """Execute a git command asynchronously as a subprocess (never with the server env)."""
    proc = await asyncio.create_subprocess_exec(
        "git", *_git_hardening(), *args,
        cwd=cwd,
        env=env or _git_env(cwd),
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE
    )
    stdout, stderr = await proc.communicate()
    return proc.returncode, stdout.decode(errors="replace").strip(), stderr.decode(errors="replace").strip()


def agent_egress_hosts() -> frozenset[str]:
    return sandbox.parse_hosts(os.getenv("MEISENTIS_AGENT_EGRESS_HOSTS", DEFAULT_AGENT_EGRESS_HOSTS))


# The agent is the Claude Code CLI in headless (-p) mode, pinned to the
# version tested in the sandbox. Installs with --ignore-scripts using only
# registry.npmjs.org; overrides must be an exact version of the same package.
AGENT_CLI_NAME = "@anthropic-ai/claude-code"
DEFAULT_AGENT_PACKAGE = AGENT_CLI_NAME + "@2.1.345"
_PINNED_PACKAGE_RE = re.compile(r"^@anthropic-ai/claude-code@\d+\.\d+\.\d+$")

# Tools the agent may use without asking. Web tools are refused: WebSearch
# runs on Anthropic's side and would bypass the sandbox's egress allowlist.
AGENT_ALLOWED_TOOLS = "Read,Edit,Write,Glob,Grep,Bash"
AGENT_DISALLOWED_TOOLS = "WebFetch,WebSearch"

# Cost caps per remediation run (on top of the sandbox timeout and the
# agent key's own spend limit). Upgrading a manifest and running its tests
# doesn't need a large model; the dollar cap is enforced by the CLI.
AGENT_MODEL = "claude-haiku-5-5"
AGENT_MAX_TURNS = 30
AGENT_MAX_BUDGET_USD = "2.00"

# Runs inside the sandbox. $1 = pinned package, $2 = instruction; both are
# passed as arguments, never interpolated into the script. With install
# scripts off, the package's bin is a placeholder, so the CLI is started
# through its bundled cli-wrapper.cjs, which execs the platform binary.
_AGENT_LAUNCHER = r"""set -e
npm install --ignore-scripts --no-audit --no-fund --no-save --silent --prefix "$HOME/agent-cli" "$1" >&2
exec node "$HOME/agent-cli/node_modules/@anthropic-ai/claude-code/cli-wrapper.cjs" \
  -p --permission-mode acceptEdits \
  --model "$5" --max-turns "$6" --max-budget-usd "$7" \
  --allowedTools "$3" --disallowedTools "$4" -- "$2"
"""


def agent_package() -> str:
    package = os.getenv("MEISENTIS_AGENT_PACKAGE", "").strip() or DEFAULT_AGENT_PACKAGE
    if not _PINNED_PACKAGE_RE.match(package):
        logger.warning("MEISENTIS_AGENT_PACKAGE must be an exact %s version (%s@x.y.z); using %s",
                       AGENT_CLI_NAME, AGENT_CLI_NAME, DEFAULT_AGENT_PACKAGE)
        return DEFAULT_AGENT_PACKAGE
    return package


def agent_argv(instruction: str) -> list[str]:
    return ["sh", "-c", _AGENT_LAUNCHER, "meisentis-agent", agent_package(), instruction,
            AGENT_ALLOWED_TOOLS, AGENT_DISALLOWED_TOOLS,
            AGENT_MODEL, str(AGENT_MAX_TURNS), AGENT_MAX_BUDGET_USD]


def _agent_bind_dirs(argv0: str) -> list[str]:
    """Read-only install prefixes the agent launcher needs inside the sandbox.

    Follows each symlink hop (e.g. /usr/local/bin/npx -> /opt/node22/bin/npx)
    and keeps the <prefix> of every <prefix>/bin/<tool> outside /usr, which
    is already mounted. npm's own package dir is covered by its prefix.
    """
    found = shutil.which(argv0, path=sandbox.agent_env()["PATH"] + ":" + os.environ.get("PATH", ""))
    prefixes: list[str] = []
    path, seen = os.path.abspath(found) if found else None, set()
    while path and path not in seen and len(seen) < 10:
        seen.add(path)
        prefix = os.path.realpath(os.path.dirname(os.path.dirname(path)))
        if not (prefix in ("/", "/usr") or prefix.startswith("/usr/")) and \
                not any(prefix == p or prefix.startswith(p + "/") for p in prefixes):
            prefixes.append(prefix)
        if not os.path.islink(path):
            break
        path = os.path.normpath(os.path.join(os.path.dirname(path), os.readlink(path)))
    return prefixes


async def run_agent(instruction: str, work_tree: str) -> tuple[int, str, str]:
    """Run the remediation agent in the sandbox. It never gets host credentials:
    only a dedicated, separately-provisioned LLM key if one is configured."""
    # Never run third-party npm install scripts (native addons would also
    # try to download binaries from hosts outside the egress allowlist).
    env = {
        "npm_config_ignore_scripts": "true",
        # No auto-update, telemetry or error reporting from inside the sandbox.
        "DISABLE_AUTOUPDATER": "1",
        "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
    }
    agent_key = os.getenv("MEISENTIS_AGENT_ANTHROPIC_API_KEY", "")
    if agent_key:
        env["ANTHROPIC_API_KEY"] = agent_key
    argv = agent_argv(instruction)
    binds: list[str] = []
    for tool in (argv[0], "node", "npm"):
        binds += [d for d in _agent_bind_dirs(tool) if d not in binds]
    return await sandbox.run_sandboxed(
        argv, work_dir=work_tree, allowed_hosts=agent_egress_hosts(), env=env,
        timeout=sandbox_timeout(), extra_ro_binds=binds,
    )


def sandbox_timeout() -> int:
    try:
        return max(30, int(os.getenv("MEISENTIS_AGENT_TIMEOUT_S", "900")))
    except ValueError:
        return 900


def _safe_manifest(tree: str, manifest_path: str) -> Optional[str]:
    """Absolute manifest path if it is a regular file inside the tree (no symlinks)."""
    full = os.path.join(tree, manifest_path)
    real_tree = os.path.realpath(tree)
    if os.path.realpath(full) != os.path.normpath(os.path.join(real_tree, manifest_path)):
        return None  # a path component is a symlink
    try:
        st = os.lstat(full)
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode) or st.st_size > _MAX_MANIFEST_BYTES:
        return None
    return full


async def execute_remediation_pipeline(
    session_id: str,
    repo_url: str,
    manifest_path: str,
    github_token: str,
    branch: str = "main"
) -> None:
    """Clone, scan for CVEs, run the patching agent in the sandbox, push, open a PR.

    Isolation model: git (which needs the token) runs only on the host, with
    a hardened config and the token passed as an env-only header, never
    written to disk. The agent runs in sandbox.run_sandboxed() against the
    work tree only: no .git directory, no host env, no host filesystem, and
    egress limited to MEISENTIS_AGENT_EGRESS_HOSTS. Only the manifest file is
    committed back.
    """
    REMEDIATION_STATUS[session_id] = {"status": "cloning", "progress": 10, "message": "Cloning repository..."}

    def _r(text) -> str:
        return redact_secrets(text, github_token)

    try:
        owner, repo = validate_inputs(repo_url, manifest_path, branch)
    except RemediationInputError as e:
        REMEDIATION_STATUS[session_id] = {"status": "failed", "progress": 0, "message": str(e)}
        return
    if not sandbox.available():
        REMEDIATION_STATUS[session_id] = {
            "status": "failed", "progress": 0,
            "message": "Remediation is disabled: the agent sandbox is not available on this server."}
        return

    # Workspace: git metadata, work tree and git HOME are siblings; only the
    # tree is ever exposed to the agent.
    ws = tempfile.mkdtemp(prefix="meisentis_remediate_")
    git_dir, tree, home = (os.path.join(ws, d) for d in ("git", "tree", "home"))
    os.makedirs(home)
    auth_env = _git_env(home, github_token)
    plain_env = _git_env(home)
    gd = [f"--git-dir={git_dir}", f"--work-tree={tree}"]

    try:
        remote = GITHUB_REMOTE.format(owner=owner, repo=repo)
        code, out, err = await run_git_command(
            ["clone", "--depth", "1", "--no-tags", "--single-branch", f"--branch={branch}",
             f"--separate-git-dir={git_dir}", "--", remote, tree], ws, auth_env)
        if code != 0:
            logger.error("Clone failed: %s", _r(err))
            REMEDIATION_STATUS[session_id] = {"status": "failed", "progress": 0, "message": f"Git clone failed: {_r(err)}"}
            return
        # Drop the gitfile so the agent cannot find or alter the git metadata.
        gitfile = os.path.join(tree, ".git")
        if os.path.lexists(gitfile) and not os.path.isdir(gitfile):
            os.remove(gitfile)

        REMEDIATION_STATUS[session_id] = {"status": "scanning", "progress": 30, "message": "Scanning manifest for security vulnerabilities..."}

        full_manifest_path = _safe_manifest(tree, manifest_path)
        if not full_manifest_path:
            REMEDIATION_STATUS[session_id] = {"status": "failed", "progress": 0, "message": f"Manifest file not found: {manifest_path}"}
            return

        with open(full_manifest_path, "rb") as f:
            manifest_bytes = f.read()

        sca_results = await scan_sca(manifest_bytes, os.path.basename(manifest_path))
        if not sca_results.get("applicable") or not sca_results.get("findings"):
            REMEDIATION_STATUS[session_id] = {"status": "completed", "progress": 100, "message": "No CVE vulnerabilities found in the manifest!"}
            return

        findings = sca_results["findings"]
        vuln_summary = ", ".join([f["cve"] for f in findings if f.get("cve")])
        logger.info("Vulnerabilities to fix: %s", vuln_summary)

        REMEDIATION_STATUS[session_id] = {"status": "remediating", "progress": 50, "message": f"Running the patching agent in the sandbox for: {vuln_summary}..."}

        instruction = (
            f"Upgrade vulnerable packages in '{manifest_path}' to patch these CVEs: {vuln_summary}. "
            f"Run standard tests to verify that the upgraded dependencies do not break the codebase."
        )

        code, out, err = await run_agent(instruction, tree)
        if code != 0:
            logger.error("Agent execution failed (exit %s): %s\nStdout: %s", code, _r(err), _r(out))
            REMEDIATION_STATUS[session_id] = {"status": "failed", "progress": 0, "message": f"Agent patching failed: {_r(err)[-500:]}"}
            return

        # Only the manifest is committed, and only if it is still a regular file.
        if not _safe_manifest(tree, manifest_path):
            REMEDIATION_STATUS[session_id] = {"status": "failed", "progress": 0,
                                              "message": "Manifest was removed or replaced by a link during patching"}
            return
        code, diff_out, _ = await run_git_command(
            [*gd, "diff", "--no-ext-diff", "--no-textconv", "--", manifest_path], ws, plain_env)
        if not diff_out:
            logger.info("No modifications detected after agent run.")
            REMEDIATION_STATUS[session_id] = {"status": "completed", "progress": 100, "message": "The agent analyzed the repository but no changes were necessary."}
            return

        REMEDIATION_STATUS[session_id] = {"status": "pushing", "progress": 80, "message": "Patch successful. Pushing changes to GitHub..."}

        new_branch = f"meisentis/patch-{uuid.uuid4().hex[:8]}"
        ident = ["-c", "user.name=Meisentis Sentinel AI", "-c", "user.email=sentinel@meisentis.com"]
        for step in (["add", "--", manifest_path],
                     [*ident, "commit", "--no-verify", "-m",
                      f"security(patch): resolve vulnerabilities: {vuln_summary}", "--", manifest_path]):
            code, out, err = await run_git_command([*gd, *step], ws, plain_env)
            if code != 0:
                logger.error("git %s failed: %s", step[0], _r(err))
                REMEDIATION_STATUS[session_id] = {"status": "failed", "progress": 0, "message": "Failed to commit the patch"}
                return

        code, out, err = await run_git_command(
            [*gd, "push", "--no-verify", "--", remote, f"HEAD:refs/heads/{new_branch}"], ws, auth_env)
        if code != 0:
            logger.error("Push failed: %s", _r(err))
            REMEDIATION_STATUS[session_id] = {"status": "failed", "progress": 0, "message": f"Failed to push branch to GitHub: {_r(err)}"}
            return

        REMEDIATION_STATUS[session_id] = {"status": "submitting_pr", "progress": 90, "message": "Submitting Pull Request..."}

        pr_title = f"🛡️ Meisentis Patch: resolve security vulnerabilities in {manifest_path}"
        pr_body = (
            "This is an automated security patch generated by the **Meisentis Sentinel Platform**.\n\n"
            "### 🛡️ Vulnerabilities addressed:\n"
        )
        for f in findings:
            pr_body += f"- **{f.get('cve', 'Unknown')}** in `{f.get('package', 'package')}`: {f.get('detail', '')}\n"
        pr_body += (
            f"\n### ⚙️ Automation details:\n"
            f"- Only `{manifest_path}` was changed.\n"
            f"- The patch was produced by an AI agent in an isolated sandbox. "
            f"It has not been verified by a human: please review and run your tests before merging.\n"
        )

        headers = {
            "Authorization": f"token {github_token}",
            "Accept": "application/vnd.github.v3+json"
        }
        payload = {"title": pr_title, "body": pr_body, "head": new_branch, "base": branch}

        async with httpx.AsyncClient() as client:
            pr_resp = await client.post(
                f"https://api.github.com/repos/{owner}/{repo}/pulls",
                json=payload,
                headers=headers,
                timeout=15.0
            )

            if pr_resp.status_code == 201:
                pr_url = pr_resp.json().get("html_url")
                REMEDIATION_STATUS[session_id] = {
                    "status": "completed",
                    "progress": 100,
                    "message": "Success! Pull Request successfully created!",
                    "pr_url": pr_url
                }
                logger.info("Pull Request created successfully: %s", pr_url)
            else:
                err_body = _r(pr_resp.text)
                logger.error("PR creation failed with status %s: %s", pr_resp.status_code, err_body)
                REMEDIATION_STATUS[session_id] = {
                    "status": "failed",
                    "progress": 0,
                    "message": f"Pushed branch successfully, but failed to automatically open PR: {err_body}"
                }

    except Exception as e:
        logger.error("Remediation pipeline crashed: %s", _r(traceback.format_exc()))
        REMEDIATION_STATUS[session_id] = {"status": "failed", "progress": 0, "message": f"Remediation pipeline error: {_r(e)}"}
    finally:
        shutil.rmtree(ws, ignore_errors=True)
