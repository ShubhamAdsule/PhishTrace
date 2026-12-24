"""Development entry point: ``python -m phishtrace`` (run from the backend directory)."""

import uvicorn

from phishtrace.config import LOOPBACK_HOST, Settings


def main() -> None:
    uvicorn.run(
        "phishtrace.main:app",
        host=LOOPBACK_HOST,
        port=Settings().backend_port,
        # Query strings can hold case search terms and indicators, so requests are not logged.
        access_log=False,
        reload=True,
        reload_dirs=["phishtrace"],
    )


if __name__ == "__main__":
    main()
