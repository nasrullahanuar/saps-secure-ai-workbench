"""Restore a Fernet backup after verifying archive and file hashes."""

import argparse
import os
import sys
from pathlib import Path

from app.backup_service import restore_encrypted_backup
from app.config import get_settings
from scripts.maintenance_auth import authenticate_it


def main() -> int:
    settings = get_settings()
    key = os.getenv("SAPS_BACKUP_KEY", "")
    if not key or key == "generate-a-fernet-key-before-use":
        print("Set SAPS_BACKUP_KEY in your local .env before restoring a backup.")
        return 2
    parser = argparse.ArgumentParser()
    parser.add_argument("--confirm-offline", action="store_true", required=True,
                        help="Confirm that the workbench process is stopped")
    parser.add_argument("backup", type=Path, help="Encrypted .fernet backup file")
    args = parser.parse_args()
    try:
        _, username = authenticate_it(settings.database_url, "restore")
        result = restore_encrypted_backup(
            settings.database_url, settings.data_dir, args.backup, key, operator_username=username,
        )
    except Exception as exc:
        print(f"FAIL: restore not verified ({type(exc).__name__}: {exc})")
        return 1
    print(f"PASS: backup hashes verified; {result['chain_message']}; {result['file_count']} files restored")
    return 0


if __name__ == "__main__":
    sys.exit(main())
