"""Add CoSec document profiles and the compliance calendar to an existing database."""

import argparse
from pathlib import Path

from scripts.migrate_report_workflow import migrate

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("database", type=Path)
    migrate(parser.parse_args().database, cosec=True)
    print("CoSec schema verified.")
