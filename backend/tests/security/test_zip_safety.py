import io
import stat
import zipfile

import pytest

from app.ingestion.zip_safe import UnsafeArchiveError, ZipLimits, safe_extract, safe_member_path


def _zip(tmp_path, entries, name="a.zip", compression=zipfile.ZIP_DEFLATED):
    p = tmp_path / name
    with zipfile.ZipFile(p, "w", compression) as zf:
        for item in entries:
            if isinstance(item, zipfile.ZipInfo):
                zf.writestr(item, b"target")
            else:
                zf.writestr(item[0], item[1])
    return p


@pytest.mark.parametrize("name", ["../evil.py", "a/../../evil.py", "/etc/passwd", "C:\\Windows\\x.dll", "..\\evil.py", "a/b:stream"])
def test_unsafe_member_names_rejected(name):
    assert safe_member_path(name) is None


def test_path_traversal_archive_rejected(tmp_path):
    z = _zip(tmp_path, [("ok.txt", "fine"), ("../../escape.txt", "pwned")])
    with pytest.raises(UnsafeArchiveError):
        safe_extract(z, tmp_path / "out")
    assert not (tmp_path / "escape.txt").exists()


def test_symlink_entries_are_skipped(tmp_path):
    info = zipfile.ZipInfo("link")
    info.external_attr = (stat.S_IFLNK | 0o777) << 16
    z = _zip(tmp_path, [("real.txt", "x"), info])
    rep = safe_extract(z, tmp_path / "out")
    assert ("link", "symlink") in rep.skipped
    assert not (tmp_path / "out" / "link").exists()


def test_zip_bomb_ratio_rejected(tmp_path):
    z = _zip(tmp_path, [("bomb.txt", b"0" * (40 * 1024 * 1024))])
    with pytest.raises(UnsafeArchiveError, match="ratio|ZIP bomb"):
        safe_extract(z, tmp_path / "out", ZipLimits(max_ratio=100))


def test_total_size_limit(tmp_path):
    z = _zip(tmp_path, [(f"f{i}.txt", b"x" * 2000) for i in range(10)], compression=zipfile.ZIP_STORED)
    with pytest.raises(UnsafeArchiveError, match="size"):
        safe_extract(z, tmp_path / "out", ZipLimits(max_total_bytes=10_000))


def test_file_count_limit(tmp_path):
    z = _zip(tmp_path, [(f"f{i}.txt", "x") for i in range(30)])
    with pytest.raises(UnsafeArchiveError, match="files"):
        safe_extract(z, tmp_path / "out", ZipLimits(max_files=10))


def test_lying_header_size_enforced_while_streaming(tmp_path):
    """An entry whose real size exceeds the declared size must be stopped during extraction."""
    p = tmp_path / "lie.zip"
    with zipfile.ZipFile(p, "w", zipfile.ZIP_STORED) as zf:
        zf.writestr("big.txt", b"A" * 50_000)
    data = bytearray(p.read_bytes())
    # patch declared uncompressed size (central directory + local header) to 10 bytes
    cd = data.rfind(b"PK\x01\x02")
    data[cd + 24:cd + 28] = (10).to_bytes(4, "little")
    data[22:26] = (10).to_bytes(4, "little")
    p.write_bytes(bytes(data))
    with pytest.raises((UnsafeArchiveError, zipfile.BadZipFile)):
        safe_extract(p, tmp_path / "out")


def test_not_a_zip(tmp_path):
    p = tmp_path / "x.zip"
    p.write_bytes(b"not a zip at all")
    with pytest.raises(UnsafeArchiveError):
        safe_extract(p, tmp_path / "out")


def test_single_root_prefix_is_stripped_and_files_not_executable(tmp_path):
    z = _zip(tmp_path, [("proj-main/app.py", "print(1)"), ("proj-main/src/x.py", "y=1")])
    rep = safe_extract(z, tmp_path / "out")
    assert rep.stripped_prefix == "proj-main"
    f = tmp_path / "out" / "app.py"
    assert f.read_text() == "print(1)"
    assert not (f.stat().st_mode & stat.S_IXUSR)


def test_encrypted_entries_rejected(tmp_path):
    p = _zip(tmp_path, [("a.txt", "x")])
    data = bytearray(p.read_bytes())
    data[6] |= 0x1  # local header general purpose flag
    cd = data.rfind(b"PK\x01\x02")
    data[cd + 8] |= 0x1
    p.write_bytes(bytes(data))
    with pytest.raises(UnsafeArchiveError, match="encrypted"):
        safe_extract(p, tmp_path / "out")


def test_in_memory_zip_helper_sanity():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("a.txt", "x")
    assert zipfile.is_zipfile(io.BytesIO(buf.getvalue()))
