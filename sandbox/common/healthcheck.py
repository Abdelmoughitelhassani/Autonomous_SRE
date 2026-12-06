"""Docker healthcheck: exit 0 when the local /health endpoint answers 200."""
import os
import sys
import urllib.request

port = os.environ.get("HTTP_PORT", "8000")
path = sys.argv[1] if len(sys.argv) > 1 else "/health"
try:
    with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=3) as resp:
        sys.exit(0 if resp.status == 200 else 1)
except Exception:
    sys.exit(1)
