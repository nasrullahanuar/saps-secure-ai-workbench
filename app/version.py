"""Source-controlled application release metadata."""

import os
from pathlib import Path
import re
import tomllib


with Path(__file__).with_name("releases.toml").open("rb") as release_file:
    RELEASES = tomllib.load(release_file)["releases"]

VERSION = RELEASES[0]["version"]
_revision = os.getenv("SAPS_BUILD_REVISION", "")
BUILD_REVISION = _revision[:12] if re.fullmatch(r"[0-9a-f]{40}", _revision) else ""
