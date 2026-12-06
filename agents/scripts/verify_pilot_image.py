"""Host-side image check BEFORE a paid campaign (2026-12-05).  Read-only: inspects one local image and computes its
runtime fingerprint in a throw-away container (``--network none``); nothing paid, no ledger.

    PYTHONPATH=agents python3 agents/scripts/verify_pilot_image.py --manifest agents/campaign/experiments/<m>.json

The image is resolved ONLY by the manifest's ``image_digest`` (never a tag); its ID must equal that digest; its
runtime fingerprint must equal the manifest's ``runtime_fingerprint`` (logic: ``sre_campaign.integrity.verify_image``).
Prints the only reference to run (``<repository>@sha256:...``).  The campaign process re-checks the fingerprint
before creating its ledger, so a launch that skipped this script still fails closed.  Exit 0 verified, 2 refused.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

from sre_campaign.integrity import verify_image


def _docker(args: list[str]) -> tuple[int, str]:
    p = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=120, check=False)
    return p.returncode, (p.stdout or "").strip()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--manifest", type=Path, required=True)
    a = ap.parse_args(argv)
    ok, msg = verify_image(json.loads(a.manifest.read_text()), _docker)
    if not ok:
        print(f"REFUSED: {msg}", file=sys.stderr)
        return 2
    print(json.dumps({"verified": True, "image": msg,
                      "run_with": f"docker run ... {msg} python -m sre_campaign.cli run --manifest ..."}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
