"""Entry point for running Northstar Supply Co. local lab."""

import os
from app import create_app

app = create_app()


if __name__ == "__main__":
    host = os.environ.get("LAB_HOST", "127.0.0.1")
    port = int(os.environ.get("LAB_PORT", "8080"))
    debug = os.environ.get("LAB_DEBUG", "false").lower() == "true"
    app.run(host=host, port=port, debug=debug)
