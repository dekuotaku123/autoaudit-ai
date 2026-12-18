"""Package a sample repository directory into a ZIP (for upload tests and the demo)."""
import sys
import zipfile
from pathlib import Path

src, dest = Path(sys.argv[1]), Path(sys.argv[2])
with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as zf:
    for p in sorted(src.rglob("*")):
        if p.is_file() and "__pycache__" not in p.parts:
            zf.write(p, Path(src.name) / p.relative_to(src))
print(dest, dest.stat().st_size)
