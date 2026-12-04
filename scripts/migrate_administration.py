"""Apply the additive account and deletion authorization schema."""

import argparse
from pathlib import Path

from scripts.migrate_report_workflow import migrate


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("database", type=Path)
    args = parser.parse_args()
    migrate(args.database, administration=True)
    print("Administration schema verified.")
