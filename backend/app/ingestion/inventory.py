"""File discovery, language identification and filtering."""
from __future__ import annotations

import fnmatch
import hashlib
import os
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

IGNORED_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "bower_components", "vendor", "third_party", "dist", "build", "out",
    "target", "__pycache__", ".venv", "venv", "env", ".tox", ".mypy_cache", ".pytest_cache", ".next", ".nuxt",
    "coverage", ".idea", ".vscode", "Pods", ".terraform", ".gradle", ".cache", "site-packages", ".eggs",
}

# Never indexed or embedded (still scanned for secrets so that their presence is reported).
SENSITIVE_GLOBS = [
    ".env", ".env.*", "*.pem", "*.key", "*.p12", "*.pfx", "*.jks", "*.keystore", "id_rsa", "id_dsa", "id_ecdsa",
    "id_ed25519", "*.ppk", ".npmrc", ".pypirc", ".netrc", ".git-credentials", "credentials", "credentials.json",
    "*.tfstate", "*.tfstate.backup", "secrets.yml", "secrets.yaml",
]
SENSITIVE_ALLOW = [".env.example", ".env.sample", ".env.template", ".env.dist"]

GENERATED_GLOBS = ["*.min.js", "*.min.css", "*.map", "*.bundle.js", "*.pb.go", "*_pb2.py", "*.lock", "package-lock.json",
                   "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "Pipfile.lock", "composer.lock", "Cargo.lock", "go.sum"]

LANG_BY_EXT = {
    ".py": "python", ".pyi": "python", ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".jsx": "javascript", ".ts": "typescript", ".tsx": "typescript", ".java": "java", ".kt": "kotlin",
    ".go": "go", ".rb": "ruby", ".php": "php", ".cs": "csharp", ".rs": "rust", ".c": "c", ".h": "c",
    ".cpp": "cpp", ".hpp": "cpp", ".scala": "scala", ".swift": "swift", ".sh": "shell", ".bash": "shell",
    ".ps1": "powershell", ".sql": "sql", ".tf": "terraform", ".hcl": "hcl", ".yaml": "yaml", ".yml": "yaml",
    ".json": "json", ".toml": "toml", ".ini": "ini", ".cfg": "ini", ".conf": "config", ".xml": "xml",
    ".html": "html", ".htm": "html", ".md": "markdown", ".rst": "text", ".txt": "text", ".properties": "properties",
    ".gradle": "groovy", ".env": "dotenv", ".vue": "vue", ".svelte": "svelte", ".css": "css", ".scss": "css",
}
LANG_BY_NAME = {
    "dockerfile": "dockerfile", "makefile": "make", "jenkinsfile": "groovy", "requirements.txt": "pip-requirements",
    "gemfile": "ruby", "procfile": "config", ".env": "dotenv", "codeowners": "text",
}
TEXT_EXTS_UNKNOWN_OK = {".lock", ".sum", ".mod", ".tfvars"}


@dataclass
class FileEntry:
    path: str  # posix, relative to repo root
    size: int
    sha256: str | None
    language: str | None
    is_binary: bool = False
    excluded_reason: str | None = None  # None => analysable
    sensitive: bool = False
    generated: bool = False
    line_count: int = 0

    @property
    def analysable(self) -> bool:
        return self.excluded_reason is None

    @property
    def indexable(self) -> bool:
        return self.analysable and not self.sensitive and not self.generated


@dataclass
class Inventory:
    root: Path
    files: list[FileEntry] = field(default_factory=list)

    def analysable(self) -> list[FileEntry]:
        return [f for f in self.files if f.analysable]

    def by_path(self) -> dict[str, FileEntry]:
        return {f.path: f for f in self.files}

    @property
    def languages(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for f in self.files:
            if f.analysable and f.language and f.language not in ("text", "markdown", "json", "yaml"):
                out[f.language] = out.get(f.language, 0) + 1
        return dict(sorted(out.items(), key=lambda kv: -kv[1]))

    @property
    def tree_hash(self) -> str:
        h = hashlib.sha256()
        for f in sorted(self.files, key=lambda x: x.path):
            h.update(f"{f.path}\0{f.sha256 or ''}\n".encode())
        return h.hexdigest()

    def read_text(self, rel_path: str) -> str:
        p = (self.root / rel_path).resolve()
        if self.root.resolve() not in p.parents:
            raise ValueError("path escapes repository root")
        return p.read_text(encoding="utf-8", errors="replace")


def detect_language(rel_path: str) -> str | None:
    name = PurePosixPath(rel_path).name
    lower = name.lower()
    if lower in LANG_BY_NAME:
        return LANG_BY_NAME[lower]
    if lower.startswith("dockerfile") or lower.endswith(".dockerfile"):
        return "dockerfile"
    if lower.startswith(".env"):
        return "dotenv"
    if lower.startswith("requirements") and lower.endswith(".txt"):
        return "pip-requirements"
    return LANG_BY_EXT.get(PurePosixPath(lower).suffix)


def _match_any(name: str, globs: list[str]) -> bool:
    return any(fnmatch.fnmatch(name, g) for g in globs)


def is_sensitive_name(name: str) -> bool:
    lower = name.lower()
    if lower in SENSITIVE_ALLOW:
        return False
    return _match_any(lower, SENSITIVE_GLOBS)


def _looks_binary(sample: bytes) -> bool:
    if b"\x00" in sample:
        return True
    if not sample:
        return False
    try:
        sample.decode("utf-8")
        return False
    except UnicodeDecodeError as exc:
        # tolerate a truncated multibyte sequence at the end of the sample
        if exc.start >= len(sample) - 4:
            return False
    text_chars = bytes(range(32, 127)) + b"\n\r\t\f\b"
    nontext = sum(1 for b in sample if b not in text_chars and b < 128)
    return nontext / len(sample) > 0.30


def build_inventory(root: str | os.PathLike, max_file_size_kb: int = 1024, max_files: int = 20000,
                    extra_ignored_dirs: set[str] | None = None) -> Inventory:
    root_path = Path(root).resolve()
    ignored = IGNORED_DIRS | (extra_ignored_dirs or set())
    inv = Inventory(root=root_path)
    count = 0
    for dirpath, dirnames, filenames in os.walk(root_path, followlinks=False):
        rel_dir = Path(dirpath).relative_to(root_path)
        keep = []
        for d in sorted(dirnames):
            full = Path(dirpath) / d
            if full.is_symlink():
                inv.files.append(FileEntry(str(PurePosixPath(*rel_dir.parts, d)), 0, None, None, excluded_reason="symlink"))
            elif d in ignored:
                inv.files.append(FileEntry(str(PurePosixPath(*rel_dir.parts, d)) + "/", 0, None, None, excluded_reason="ignored_directory"))
            else:
                keep.append(d)
        dirnames[:] = keep
        for fname in sorted(filenames):
            count += 1
            if count > max_files:
                raise ValueError(f"repository contains more than {max_files} files")
            full = Path(dirpath) / fname
            rel = str(PurePosixPath(*rel_dir.parts, fname))
            if full.is_symlink():
                inv.files.append(FileEntry(rel, 0, None, None, excluded_reason="symlink"))
                continue
            size = full.stat().st_size
            lang = detect_language(rel)
            entry = FileEntry(rel, size, None, lang)
            entry.sensitive = is_sensitive_name(fname)
            entry.generated = _match_any(fname.lower(), GENERATED_GLOBS)
            if size > max_file_size_kb * 1024:
                entry.excluded_reason = "too_large"
                inv.files.append(entry)
                continue
            data = full.read_bytes()
            entry.sha256 = hashlib.sha256(data).hexdigest()
            if _looks_binary(data[:8192]):
                entry.is_binary = True
                entry.excluded_reason = "binary"
            else:
                entry.line_count = data.count(b"\n") + (0 if data.endswith(b"\n") or not data else 1)
            inv.files.append(entry)
    return inv


def read_git_head_sha(root: str | os.PathLike) -> str | None:
    """Best-effort commit SHA from an uploaded archive's .git directory (read-only, git is never run)."""
    git_dir = Path(root) / ".git"
    head = git_dir / "HEAD"
    try:
        content = head.read_text(encoding="utf-8").strip()
    except OSError:
        return None
    import re

    if re.fullmatch(r"[0-9a-f]{40}", content):
        return content
    if content.startswith("ref: "):
        ref = content[5:].strip()
        if ".." in ref:
            return None
        ref_file = git_dir / ref
        try:
            sha = ref_file.read_text(encoding="utf-8").strip()
            if re.fullmatch(r"[0-9a-f]{40}", sha):
                return sha
        except OSError:
            pass
        try:
            for line in (git_dir / "packed-refs").read_text(encoding="utf-8").splitlines():
                parts = line.strip().split(" ")
                if len(parts) == 2 and parts[1] == ref and re.fullmatch(r"[0-9a-f]{40}", parts[0]):
                    return parts[0]
        except OSError:
            pass
    return None
