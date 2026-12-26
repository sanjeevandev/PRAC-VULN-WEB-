"""CLI helper to reset the synthetic lab database to its initial state."""

import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app import create_app
from app.db import reset_database


def main() -> None:
    app = create_app()
    with app.app_context():
        reset_database(app)
    print("Northstar Supply Co. lab database reset successfully.")


if __name__ == "__main__":
    main()
