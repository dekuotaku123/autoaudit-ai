"""Hardened ZIP extraction.

Defends against:
  * path traversal (``../``, absolute paths, Windows drive letters, backslash tricks)
  * symlink entries (skipped, never materialised)
  * ZIP bombs: entry-count cap, declared-size cap, per-entry and global compression
    ratio caps, and a *streaming* byte cap that does not trust header values
  * encrypted entries and duplicate names
Nothing inside the archive is ever executed.
"""
from __future__ import annotations

import os
import stat
import zipfile
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath


class UnsafeArchiveError(ValueError):
    """Raised when an archive violates a safety policy."""


@dataclass
class ZipLimits:
    max_files: int = 20000
    max_total_bytes: int = 500 * 1024 * 1024
    max_entry_bytes: int = 100 * 1024 * 1024
    max_ratio: int = 100


@dataclass
class ExtractionReport:
    files_written: int = 0
    bytes_written: int = 0
    skipped: list[tuple[str, str]] = field(default_factory=list)  # (name, reason)
    stripped_prefix: str | None = None


def _is_symlink(info: zipfile.ZipInfo) -> bool:
    mode = (info.external_attr >> 16) & 0xFFFF
    return stat.S_ISLNK(mode)


def safe_member_path(name: str) -> PurePosixPath | None:
    """Return a normalised relative path, or None when the name is unsafe."""
    if not name or "\x00" in name:
        return None
    norm = name.replace("\\", "/")
    if norm.startswith("/") or (len(norm) > 1 and norm[1] == ":"):
        return None
    parts = [p for p in norm.split("/") if p not in ("", ".")]
    if not parts or any(p == ".." for p in parts):
        return None
    if any(":" in p for p in parts):  # NTFS alternate data streams / drive tricks
        return None
    return PurePosixPath(*parts)


def _common_prefix(paths: list[PurePosixPath]) -> str | None:
    tops = {p.parts[0] for p in paths if len(p.parts) > 1}
    singles = [p for p in paths if len(p.parts) == 1]
    if len(tops) == 1 and not singles:
        return next(iter(tops))
    return None


def safe_extract(zip_path: str | os.PathLike, dest: str | os.PathLike, limits: ZipLimits | None = None) -> ExtractionReport:
    limits = limits or ZipLimits()
    dest_root = Path(dest).resolve()
    dest_root.mkdir(parents=True, exist_ok=True)
    report = ExtractionReport()

    if not zipfile.is_zipfile(zip_path):
        raise UnsafeArchiveError("file is not a valid ZIP archive")

    with zipfile.ZipFile(zip_path) as zf:
        infos = zf.infolist()
        file_infos = [i for i in infos if not i.is_dir()]
        if len(file_infos) > limits.max_files:
            raise UnsafeArchiveError(f"archive contains {len(file_infos)} files (limit {limits.max_files})")
        declared_total = sum(i.file_size for i in file_infos)
        if declared_total > limits.max_total_bytes:
            raise UnsafeArchiveError("archive declared uncompressed size exceeds the limit")
        compressed_total = sum(i.compress_size for i in file_infos) or 1
        if declared_total / compressed_total > limits.max_ratio and declared_total > 10 * 1024 * 1024:
            raise UnsafeArchiveError("archive compression ratio is suspicious (possible ZIP bomb)")

        candidates: list[tuple[zipfile.ZipInfo, PurePosixPath]] = []
        seen: set[str] = set()
        for info in file_infos:
            rel = safe_member_path(info.filename)
            if rel is None:
                raise UnsafeArchiveError(f"unsafe path in archive: {info.filename!r}")
            if info.flag_bits & 0x1:
                raise UnsafeArchiveError("encrypted archive entries are not supported")
            if _is_symlink(info):
                report.skipped.append((info.filename, "symlink"))
                continue
            key = str(rel).lower()
            if key in seen:
                report.skipped.append((info.filename, "duplicate"))
                continue
            seen.add(key)
            candidates.append((info, rel))

        prefix = _common_prefix([rel for _, rel in candidates])
        report.stripped_prefix = prefix

        total = 0
        for info, rel in candidates:
            if prefix:
                rel = PurePosixPath(*rel.parts[1:])
            if info.file_size > limits.max_entry_bytes:
                report.skipped.append((info.filename, "entry_too_large"))
                continue
            if info.compress_size and info.file_size / max(info.compress_size, 1) > limits.max_ratio * 10 and info.file_size > 1024 * 1024:
                raise UnsafeArchiveError(f"entry {info.filename!r} has an extreme compression ratio")
            target = (dest_root / Path(*rel.parts)).resolve()
            if dest_root not in target.parents:
                raise UnsafeArchiveError(f"entry escapes extraction root: {info.filename!r}")
            target.parent.mkdir(parents=True, exist_ok=True)
            written = 0
            with zf.open(info) as src, open(target, "wb") as out:
                while True:
                    chunk = src.read(64 * 1024)
                    if not chunk:
                        break
                    written += len(chunk)
                    total += len(chunk)
                    # Do not trust header sizes: enforce limits on actual bytes.
                    if written > limits.max_entry_bytes or written > max(info.file_size, 1) * 2 + 1024:
                        out.close()
                        target.unlink(missing_ok=True)
                        raise UnsafeArchiveError(f"entry {info.filename!r} expands beyond its declared size")
                    if total > limits.max_total_bytes:
                        out.close()
                        target.unlink(missing_ok=True)
                        raise UnsafeArchiveError("archive expands beyond the uncompressed size limit")
                    out.write(chunk)
            os.chmod(target, 0o640)  # never executable
            report.files_written += 1
            report.bytes_written += written
    return report
