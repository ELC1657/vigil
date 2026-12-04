"""Download public attack-log datasets into samples/ (gitignored).

Usage:
    python scripts/get_samples.py            # EVTX-ATTACK-SAMPLES (~6 MB zip, ~60 MB extracted)
    python scripts/get_samples.py --force    # re-download even if present

The datasets are third-party content. They are downloaded on demand and never
committed to this repository.
"""

from __future__ import annotations

import argparse
import io
import shutil
import sys
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "samples"

DATASETS = {
    "EVTX-ATTACK-SAMPLES": "https://codeload.github.com/sbousseaden/EVTX-ATTACK-SAMPLES/zip/refs/heads/master",
}


def download(name: str, url: str, force: bool) -> None:
    target = SAMPLES / name
    if target.exists() and not force:
        print(f"[skip] {name} already in {target} (use --force to refresh)")
        return
    if target.exists():
        shutil.rmtree(target)

    print(f"[get ] {name} <- {url}")
    with urllib.request.urlopen(url, timeout=120) as resp:
        data = resp.read()
    print(f"[ok  ] {len(data) / 1e6:.1f} MB downloaded, extracting")

    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        # GitHub zips wrap everything in "<repo>-<branch>/"; strip that prefix.
        for member in zf.infolist():
            parts = Path(member.filename).parts[1:]
            if not parts or member.is_dir():
                continue
            dest = target.joinpath(*parts).resolve()
            if not dest.is_relative_to(target.resolve()):  # zip-slip guard
                print(f"[warn] skipping suspicious path {member.filename}", file=sys.stderr)
                continue
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(zf.read(member))

    count = sum(1 for _ in target.rglob("*.evtx"))
    print(f"[done] {name}: {count} .evtx files in {target}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--force", action="store_true", help="re-download existing datasets")
    args = parser.parse_args()

    SAMPLES.mkdir(exist_ok=True)
    for name, url in DATASETS.items():
        download(name, url, args.force)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
