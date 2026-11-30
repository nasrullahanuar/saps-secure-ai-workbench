"""Create a local .env with random secrets. An existing .env is never changed."""

from pathlib import Path
import secrets

from cryptography.fernet import Fernet

ROOT = Path(__file__).resolve().parents[1]


def create_env(root: Path = ROOT) -> bool:
    target = root / ".env"
    if target.exists():
        print(".env already exists; left unchanged.")
        return False
    text = (root / ".env.example").read_text(encoding="utf-8")
    text = text.replace("replace-with-a-random-value-before-use", secrets.token_urlsafe(48))
    text = text.replace("generate-a-fernet-key-before-use", Fernet.generate_key().decode())
    target.write_text(text, encoding="utf-8")
    print("Created .env with new local secrets (not displayed).")
    return True


if __name__ == "__main__":
    create_env()
