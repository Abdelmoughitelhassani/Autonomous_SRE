"""Runtime integrity of a paid campaign (2026-12-05): the content fingerprint of the code a process actually runs.

A container cannot learn its own image digest (no Docker socket is ever mounted into a campaign container, and must
not be).  What it CAN prove is the content of the code it executes.  ``runtime_fingerprint`` hashes, file by file,
every Python source / extension / ``.pth`` file reachable from the interpreter's import path (``sys.path``: the
working directory's packages, the standard library, site-packages) plus the interpreter version and the exact
``sys.path`` itself.  A manifest that declares ``runtime_fingerprint`` is refused (fail-closed, before any ledger is
created and before any provider request) by any process whose fingerprint differs: another image behind the same
tag, a mounted or patched ``sre_agents``, an extra ``PYTHONPATH`` / user site / ``sitecustomize``, a different
working directory or Python build.  Identical content gives an identical fingerprint - and identical behaviour.

The image digest itself is checked on the host, before ``docker run``, by ``scripts/verify_pilot_image.py``.
"""

from __future__ import annotations

import hashlib
import os
import sys
from pathlib import Path

FINGERPRINT_VERSION = "1"
# Only what Python can import or execute; data mounts (eval-data, campaign/) never change the fingerprint.
CODE_SUFFIXES = (".py", ".pth", ".so", ".pyd")
SKIP_DIRS = frozenset({"__pycache__", "eval-data", ".git"})
# Variables that change what the interpreter imports or runs at start-up: they must be unset for a paid campaign.
IMPORT_ENV = ("PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP", "PYTHONUSERBASE", "PYTHONINSPECT", "PYTHONSAFEPATH",
              "PYTHONPLATLIBDIR", "PYTHONEXECUTABLE")


def _code_files(root: Path) -> list[Path]:
    out: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        out.extend(Path(dirpath) / f for f in filenames if f.endswith(CODE_SUFFIXES))
    return out


def runtime_fingerprint(path_entries: list[str] | None = None) -> dict[str, object]:
    """sha256 over (version, interpreter, sys.path, import-environment, every code file under every sys.path dir)."""
    entries = list(sys.path if path_entries is None else path_entries)
    h = hashlib.sha256()
    h.update(f"fingerprint-v{FINGERPRINT_VERSION}\n{sys.version}\n{sys.executable}\n".encode())
    h.update(("sys.path=" + "\x00".join(entries) + "\n").encode())
    h.update(("env=" + "\x00".join(f"{k}={os.environ.get(k, '')}" for k in IMPORT_ENV) + "\n").encode())
    seen: set[str] = set()
    files = 0
    for entry in entries:
        root = Path(entry or os.getcwd())
        if not root.is_dir():
            h.update(f"missing:{entry}\n".encode())
            continue
        for f in sorted(_code_files(root)):
            real = os.path.realpath(f)
            if real in seen:
                continue
            seen.add(real)
            try:
                digest = hashlib.sha256(Path(real).read_bytes()).hexdigest()
            except OSError:
                digest = "unreadable"
            h.update(f"{f}\x00{digest}\n".encode())
            files += 1
    return {"sha256": h.hexdigest(), "files": files, "version": FINGERPRINT_VERSION}


def runtime_mismatch(expected: str | None) -> str | None:
    """None when this process runs the expected code; otherwise the refusal reason (fail-closed)."""
    if not expected:
        return "the manifest declares no runtime fingerprint"
    set_env = [k for k in IMPORT_ENV if os.environ.get(k)]
    if set_env:
        return f"import-path environment variables are set ({', '.join(set_env)}): not the approved runtime"
    actual = runtime_fingerprint()["sha256"]
    if actual != expected:
        return (f"runtime fingerprint {actual[:16]}... differs from the approved {expected[:16]}...: this process "
                "does not run the approved image (other image behind the tag, mounted or modified code, other "
                "working directory or Python environment)")
    return None


def verify_image(manifest: dict, run, repository: str = "autonomous-sre/agent-orchestrator-pilot") -> tuple[bool, str]:
    """HOST-side check before ``docker run`` (``run(args) -> (exit code, stdout)`` executes ``docker <args>``):
    the image is resolved ONLY by the manifest's digest (never a tag), its local ID must equal that digest, and its
    runtime fingerprint, recomputed inside that exact image, must equal the manifest's.  Returns (ok, image ref or
    refusal reason)."""
    import json
    import re
    digest, expected = manifest.get("image_digest"), manifest.get("runtime_fingerprint")
    if not digest or not expected:
        return False, "the manifest declares no image_digest / runtime_fingerprint: nothing binds it to an image"
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", str(digest)) or not re.fullmatch(r"[0-9a-f]{64}", str(expected)):
        return False, "malformed image_digest or runtime_fingerprint"
    ref = f"{repository}@{digest}"                      # by digest only: a tag can never be substituted
    code, image_id = run(["image", "inspect", ref, "--format", "{{.Id}}"])
    if code != 0 or not image_id:
        return False, f"image {ref} is not present locally"
    if image_id.strip() != digest:
        return False, f"image {ref} resolves to {image_id.strip()}, not to the approved digest"
    code, out = run(["run", "--rm", "--network", "none", "--entrypoint", "python", ref, "-m", "sre_campaign.integrity"])
    if code != 0:
        return False, f"could not compute the runtime fingerprint inside {ref}"
    try:
        actual = json.loads(out.strip().splitlines()[-1])["sha256"]
    except (ValueError, KeyError, IndexError, TypeError):
        return False, "unreadable runtime fingerprint output"
    if actual != expected:
        return False, f"runtime fingerprint of {ref} is {actual}, the manifest approves {expected}"
    return True, ref


if __name__ == "__main__":          # python -m sre_campaign.integrity  -> the fingerprint of THIS runtime
    import json
    print(json.dumps(runtime_fingerprint()))
