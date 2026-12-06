"""Entry point: ``python -m sre_agents.main``."""

from __future__ import annotations

import uvicorn

from .api import create_app
from .settings import ConfigError, Settings


def main() -> None:
    settings = Settings()
    try:
        settings.check_llm()
    except ConfigError as exc:
        raise SystemExit(f"configuration error: {exc}") from None
    uvicorn.run(create_app(settings), host="0.0.0.0", port=settings.http_port, log_level="warning",
                access_log=False)


if __name__ == "__main__":
    main()
