"""Git repository fetching with SSRF protections.

Controls:
  * HTTPS only; no credentials, ports, query strings or fragments in the URL
  * host allow-list (github.com, gitlab.com, bitbucket.org by default)
  * DNS resolution check: every resolved address must be public (no loopback,
    private, link-local, CGNAT, multicast, reserved or metadata addresses)
  * git runs with all protocols disabled except https, redirects disabled,
    hooks disabled, symlinks materialised as plain files, no submodules,
    shallow single-branch clone, hard timeout, no terminal prompts
  * private-repo tokens are passed through GIT_CONFIG_* environment variables,
    never on the command line, and are never logged

Residual risk: DNS rebinding between our check and git's own resolution. The
host allow-list is the primary control; see docs/SECURITY.md.
"""
from __future__ import annotations

import base64
import ipaddress
import os
import re
import shutil
import socket
import subprocess
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from app.core.config import get_settings


class GitFetchError(ValueError):
    pass


_BRANCH_RE = re.compile(r"^(?!-)(?!.*\.\.)(?!.*//)[A-Za-z0-9._/\-]{1,200}(?<!\.lock)(?<!/)$")
_PATH_RE = re.compile(r"^/[A-Za-z0-9._\-]+/[A-Za-z0-9._\-]+?(?:\.git)?/?$")


@dataclass
class ParsedRepoUrl:
    url: str
    host: str
    owner: str
    name: str


def _ip_is_public(ip: ipaddress._BaseAddress) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return not (
        ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast
        or ip.is_reserved or ip.is_unspecified or ip in ipaddress.ip_network("100.64.0.0/10")
    )


def validate_repo_url(url: str, resolve: bool = True) -> ParsedRepoUrl:
    settings = get_settings()
    url = (url or "").strip()
    if len(url) > 300:
        raise GitFetchError("repository URL is too long")
    parts = urlsplit(url)
    if parts.scheme != "https":
        raise GitFetchError("only https:// repository URLs are allowed")
    if parts.username or parts.password or "@" in parts.netloc:
        raise GitFetchError("credentials must not be embedded in the repository URL")
    if parts.port not in (None, 443):
        raise GitFetchError("custom ports are not allowed")
    if parts.query or parts.fragment:
        raise GitFetchError("query strings and fragments are not allowed")
    host = (parts.hostname or "").lower().rstrip(".")
    if not host:
        raise GitFetchError("repository URL has no host")
    try:
        ipaddress.ip_address(host.strip("[]"))
        is_ip = True
    except ValueError:
        is_ip = False
    if is_ip or re.fullmatch(r"[0-9.]+|0x[0-9a-f.x]+", host):
        raise GitFetchError("IP-address hosts are not allowed")
    if host not in settings.allowed_git_hosts and not settings.git_allow_any_public_host:
        raise GitFetchError(f"host {host!r} is not in the allowed list ({', '.join(sorted(settings.allowed_git_hosts))})")
    if not _PATH_RE.match(parts.path):
        raise GitFetchError("repository URL must look like https://host/owner/repo")
    if resolve:
        try:
            infos = socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
        except socket.gaierror as exc:
            raise GitFetchError(f"could not resolve {host}") from exc
        for info in infos:
            ip = ipaddress.ip_address(info[4][0])
            if not _ip_is_public(ip):
                raise GitFetchError("repository host resolves to a non-public address")
    seg = [s for s in parts.path.split("/") if s]
    name = seg[1][:-4] if seg[1].endswith(".git") else seg[1]
    clean = f"https://{host}/{seg[0]}/{name}.git"
    return ParsedRepoUrl(url=clean, host=host, owner=seg[0], name=name)


def validate_branch(branch: str | None) -> str | None:
    if branch is None or branch == "":
        return None
    if not _BRANCH_RE.match(branch):
        raise GitFetchError("invalid branch name")
    return branch


def _git_env(token: str | None) -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": os.environ.get("HOME", "/tmp"),
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_ASKPASS": "/bin/false",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_LFS_SKIP_SMUDGE": "1",
    }
    cfg = [
        ("protocol.allow", "never"),
        ("protocol.https.allow", "always"),
        ("http.followRedirects", "false"),
        ("core.hooksPath", "/dev/null"),
        ("core.symlinks", "false"),
        ("core.fsmonitor", "false"),
        ("submodule.recurse", "false"),
        ("transfer.fsckObjects", "true"),
    ]
    if token:
        basic = base64.b64encode(f"x-access-token:{token}".encode()).decode()
        cfg.append(("http.extraHeader", f"Authorization: Basic {basic}"))
    env["GIT_CONFIG_COUNT"] = str(len(cfg))
    for i, (k, v) in enumerate(cfg):
        env[f"GIT_CONFIG_KEY_{i}"] = k
        env[f"GIT_CONFIG_VALUE_{i}"] = v
    return env


def _run_git(args: list[str], cwd: str | None, token: str | None, timeout: int) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(
            ["git", *args], cwd=cwd, env=_git_env(token), capture_output=True, text=True, timeout=timeout, check=False
        )
    except subprocess.TimeoutExpired as exc:
        raise GitFetchError("git operation timed out") from exc


def list_remote_branches(url: str, token: str | None = None) -> list[str]:
    parsed = validate_repo_url(url)
    proc = _run_git(["ls-remote", "--heads", "--", parsed.url], None, token, 30)
    if proc.returncode != 0:
        raise GitFetchError("could not list branches (repository missing, private, or unreachable)")
    branches = []
    for line in proc.stdout.splitlines():
        _, _, ref = line.partition("\t")
        if ref.startswith("refs/heads/"):
            branches.append(ref[len("refs/heads/"):])
    return sorted(branches)


@dataclass
class CloneResult:
    path: Path
    commit_sha: str
    branch: str


def clone_repository(url: str, dest: str | os.PathLike, branch: str | None = None, token: str | None = None) -> CloneResult:
    settings = get_settings()
    parsed = validate_repo_url(url)
    branch = validate_branch(branch)
    dest_path = Path(dest)
    if dest_path.exists():
        shutil.rmtree(dest_path)
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    args = ["clone", "--depth", "1", "--single-branch", "--no-tags", "--no-recurse-submodules"]
    if branch:
        args += ["--branch", branch]
    args += ["--", parsed.url, str(dest_path)]
    proc = _run_git(args, None, token, settings.git_clone_timeout_s)
    if proc.returncode != 0:
        shutil.rmtree(dest_path, ignore_errors=True)
        raise GitFetchError("git clone failed (repository missing, private, redirected, or unreachable)")
    sha = _run_git(["rev-parse", "HEAD"], str(dest_path), None, 30).stdout.strip()
    actual_branch = branch or _run_git(["rev-parse", "--abbrev-ref", "HEAD"], str(dest_path), None, 30).stdout.strip()
    shutil.rmtree(dest_path / ".git", ignore_errors=True)  # history is not needed for static auditing
    # enforce size limit after clone
    total = 0
    for root, _dirs, files in os.walk(dest_path):
        for f in files:
            try:
                total += os.lstat(os.path.join(root, f)).st_size
            except OSError:
                pass
    if total > settings.max_uncompressed_mb * 1024 * 1024:
        shutil.rmtree(dest_path, ignore_errors=True)
        raise GitFetchError("repository exceeds the maximum allowed size")
    if not re.fullmatch(r"[0-9a-f]{40}", sha or ""):
        raise GitFetchError("could not determine commit SHA")
    return CloneResult(dest_path, sha, actual_branch or "HEAD")
