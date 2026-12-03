"""Rebuild samples/ with the fixed seed. Run from the repository root: python scripts/make_samples.py"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from p11lint import samples  # noqa: E402

for path in samples.write(ROOT / "samples"):
    print(f"wrote {path.relative_to(ROOT)}")
