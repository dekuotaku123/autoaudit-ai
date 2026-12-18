import socket

import pytest

from app.ingestion import git_fetch
from app.ingestion.git_fetch import GitFetchError, validate_branch, validate_repo_url


@pytest.mark.parametrize("url", [
    "http://github.com/a/b",                      # not https
    "git@github.com:a/b.git",                     # ssh
    "file:///etc/passwd",
    "https://127.0.0.1/a/b",                      # IP host
    "https://[::1]/a/b",
    "https://2130706433/a/b",                     # integer IP
    "https://user:pass@github.com/a/b",           # credentials
    "https://github.com:8443/a/b",                # port
    "https://github.com/a/b?x=1",                 # query
    "https://evil.example.com/a/b",               # host not allowed
    "https://169.254.169.254/latest/meta-data",   # metadata service
    "https://github.com/a",                       # not owner/repo
    "https://github.com/a/b/../../c",
])
def test_rejected_urls(url):
    with pytest.raises(GitFetchError):
        validate_repo_url(url, resolve=False)


def test_valid_url_normalised():
    p = validate_repo_url("https://github.com/octocat/Hello-World", resolve=False)
    assert p.url == "https://github.com/octocat/Hello-World.git"
    assert (p.owner, p.name) == ("octocat", "Hello-World")


def test_allowed_host_resolving_to_private_ip_is_rejected(monkeypatch):
    def fake_getaddrinfo(host, port, *a, **k):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", port))]

    monkeypatch.setattr(git_fetch.socket, "getaddrinfo", fake_getaddrinfo)
    with pytest.raises(GitFetchError, match="non-public"):
        validate_repo_url("https://github.com/a/b", resolve=True)


def test_ipv4_mapped_ipv6_loopback_rejected(monkeypatch):
    monkeypatch.setattr(git_fetch.socket, "getaddrinfo",
                        lambda h, p, *a, **k: [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::ffff:127.0.0.1", p, 0, 0))])
    with pytest.raises(GitFetchError):
        validate_repo_url("https://github.com/a/b", resolve=True)


@pytest.mark.parametrize("branch", ["-upload-pack=evil", "a..b", "x.lock", "a b", "a//b", "../x"])
def test_bad_branches(branch):
    with pytest.raises(GitFetchError):
        validate_branch(branch)


def test_good_branch():
    assert validate_branch("feature/compliance-1.2") == "feature/compliance-1.2"


def test_git_env_never_puts_token_on_command_line():
    env = git_fetch._git_env("ghp_DUMMYTOKEN")
    assert env["GIT_TERMINAL_PROMPT"] == "0"
    keys = {env[k]: env[k.replace("KEY", "VALUE")] for k in env if k.startswith("GIT_CONFIG_KEY_")}
    assert keys["protocol.allow"] == "never" and keys["protocol.https.allow"] == "always"
    assert keys["http.followRedirects"] == "false" and keys["core.hooksPath"] == "/dev/null"
    assert "ghp_DUMMYTOKEN" not in keys["http.extraHeader"]  # base64-encoded basic credential, env only
