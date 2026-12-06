"""Create a local .env with random secrets. Existing values in a .env are never changed."""

from pathlib import Path
import secrets

from cryptography.fernet import Fernet

ROOT = Path(__file__).resolve().parents[1]

# Settings added after the first release. An older .env gets just these lines appended.
ADDED_LATER = {"SAPS_FINGERPRINT_KEY": lambda: secrets.token_urlsafe(32)}


def create_env(root: Path = ROOT) -> bool:
    target = root / ".env"
    if target.exists():
        existing = target.read_text(encoding="utf-8")
        names = {line.split("=", 1)[0].strip() for line in existing.splitlines() if "=" in line}
        missing = [name for name in ADDED_LATER if name not in names]
        if not missing:
            print(".env already exists; left unchanged.")
            return False
        separator = "" if existing.endswith("\n") or not existing else "\n"
        added = "".join(f"{name}={ADDED_LATER[name]()}\n" for name in missing)
        target.write_text(existing + separator + added, encoding="utf-8")
        print(f".env already exists; added missing setting(s) {', '.join(missing)} (values not displayed).")
        return True
    text = (root / ".env.example").read_text(encoding="utf-8")
    text = text.replace("replace-with-a-random-value-before-use", secrets.token_urlsafe(48))
    text = text.replace("generate-a-fernet-key-before-use", Fernet.generate_key().decode())
    text = text.replace("generate-a-fingerprint-key-before-use", secrets.token_urlsafe(32))
    target.write_text(text, encoding="utf-8")
    print("Created .env with new local secrets (not displayed).")
    return True


if __name__ == "__main__":
    create_env()
