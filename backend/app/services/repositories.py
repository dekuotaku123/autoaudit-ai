"""Repository ingestion helpers used by the API (upload storage and pre-validation)."""
from __future__ import annotations

import hashlib
import os
import uuid
import zipfile
from pathlib import Path

from fastapi import HTTPException, UploadFile, status

from app.core.config import get_settings
from app.ingestion.zip_safe import safe_member_path


async def store_upload(file: UploadFile) -> tuple[Path, str, int]:
    """Stream an upload to disk with a hard byte cap. Returns (path, sha256, size)."""
    s = get_settings()
    max_bytes = s.max_upload_mb * 1024 * 1024
    name = (file.filename or "").lower()
    if not name.endswith(".zip"):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "only .zip archives are accepted")
    upload_dir = Path(s.upload_dir)
    upload_dir.mkdir(parents=True, exist_ok=True)
    dest = upload_dir / f"{uuid.uuid4()}.zip"
    h = hashlib.sha256()
    size = 0
    try:
        with open(dest, "wb") as out:
            while True:
                chunk = await file.read(1024 * 1024)
                if not chunk:
                    break
                size += len(chunk)
                if size > max_bytes:
                    raise HTTPException(status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, f"archive exceeds {s.max_upload_mb} MB")
                h.update(chunk)
                out.write(chunk)
        os.chmod(dest, 0o600)
        precheck_zip(dest)
    except HTTPException:
        dest.unlink(missing_ok=True)
        raise
    except Exception:
        dest.unlink(missing_ok=True)
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "could not process the uploaded archive")
    return dest, h.hexdigest(), size


def precheck_zip(path: Path) -> None:
    """Metadata-only validation (no extraction). Full streaming checks run again at extraction time."""
    s = get_settings()
    if not zipfile.is_zipfile(path):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "file is not a valid ZIP archive")
    with zipfile.ZipFile(path) as zf:
        infos = [i for i in zf.infolist() if not i.is_dir()]
        if not infos:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "archive is empty")
        if len(infos) > s.max_file_count:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, f"archive has more than {s.max_file_count} files")
        declared = sum(i.file_size for i in infos)
        if declared > s.max_uncompressed_mb * 1024 * 1024:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "archive expands beyond the allowed size (possible ZIP bomb)")
        compressed = sum(i.compress_size for i in infos) or 1
        if declared > 10 * 1024 * 1024 and declared / compressed > s.max_compression_ratio:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "archive compression ratio is suspicious (possible ZIP bomb)")
        for i in infos:
            if safe_member_path(i.filename) is None:
                raise HTTPException(status.HTTP_400_BAD_REQUEST, "archive contains unsafe paths (path traversal)")
            if i.flag_bits & 0x1:
                raise HTTPException(status.HTTP_400_BAD_REQUEST, "encrypted archives are not supported")
