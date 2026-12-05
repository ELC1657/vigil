"""Download public attack-log datasets into samples/ (gitignored).

Usage:
    python scripts/get_samples.py            # EVTX-ATTACK-SAMPLES (~6 MB zip, ~60 MB extracted)
    python scripts/get_samples.py --sigma    # also the SigmaHQ Windows rules, at a pinned commit
    python scripts/get_samples.py --force    # re-download even if present

The datasets are third-party content. They are downloaded on demand and never
committed to this repository. SigmaHQ rules are under the Detection Rule License
(samples/sigma/LICENSE); Vigil only reads them.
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

# The SigmaHQ rule set is pinned, so the Sigma validation report and its tests are
# reproducible. Update both together: change the hash, re-download with --force, then
# run scripts/validate_sigma.py.
SIGMA_COMMIT = "9688134317a26242bf6e3a1a047e2a4451fcd648"
SIGMA_URL = f"https://codeload.github.com/SigmaHQ/sigma/zip/{SIGMA_COMMIT}"
SIGMA_KEEP = ("rules/windows/", "LICENSE")


def download(
    name: str, url: str, force: bool, keep: tuple[str, ...] = (), marker: str = ""
) -> None:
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
            if keep and not "/".join(parts).startswith(keep):
                continue
            dest = target.joinpath(*parts).resolve()
            if not dest.is_relative_to(target.resolve()):  # zip-slip guard
                print(f"[warn] skipping suspicious path {member.filename}", file=sys.stderr)
                continue
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(zf.read(member))

    if marker:
        (target / "COMMIT").write_text(marker + "\n", encoding="utf-8")
    count = sum(1 for _ in target.rglob("*.evtx")) + sum(1 for _ in target.rglob("*.yml"))
    print(f"[done] {name}: {count} files in {target}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--force", action="store_true", help="re-download existing datasets")
    parser.add_argument(
        "--sigma", action="store_true", help=f"also get SigmaHQ Windows rules ({SIGMA_COMMIT[:12]})"
    )
    args = parser.parse_args()

    SAMPLES.mkdir(exist_ok=True)
    for name, url in DATASETS.items():
        download(name, url, args.force)
    if args.sigma:
        download("sigma", SIGMA_URL, args.force, keep=SIGMA_KEEP, marker=SIGMA_COMMIT)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
