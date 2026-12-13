"""Verify release metadata and documentation against a Git comparison revision."""

import argparse
from pathlib import Path
import subprocess
import tomllib


ROOT = Path(__file__).resolve().parents[1]
HISTORY = "app/releases.toml"
PACKAGE = "pyproject.toml"
USER_GUIDES = {"app/templates/user_manual.html", "app/templates/audit_manual.html"}
SYSTEM_GUIDE = "app/templates/system_documentation.html"
PUBLIC_WORKFLOWS = {
    "app/main.py", "app/system_audit.py", "app/ollama_client.py", "app/workflow_policy.py", "app/report_workflow.py",
    "app/ledger_checks.py", "app/audit_fees.py", "app/app_help.py", "app/operations.py",
    "app/department_reports.py", "app/document_extraction.py",
    "app/retrieval.py", "app/cosec.py", "app/auth.py", "app/permissions.py",
}


def git(*args: str) -> str:
    return subprocess.check_output(("git", *args), cwd=ROOT, text=True, encoding="utf-8")


def load_file(path: str, revision: str | None) -> dict:
    data = git("show", f"{revision}:{path}") if revision else (ROOT / path).read_text(encoding="utf-8")
    return tomllib.loads(data)


def version_key(version: str) -> tuple[int, ...]:
    parts = version.split(".")
    if len(parts) != 3 or not all(part.isascii() and part.isdecimal() for part in parts):
        raise ValueError(f"Expected a numeric major.minor.patch version, got {version!r}")
    return tuple(int(part) for part in parts)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", help="Compare changed files and versions against this Git revision")
    parser.add_argument("--head", help="Check that revision instead of the working tree")
    args = parser.parse_args()
    releases = load_file(HISTORY, args.head)["releases"]
    current = load_file(PACKAGE, args.head)["project"]["version"]
    versions = [version_key(release["version"]) for release in releases]
    if not releases or releases[0]["version"] != current or versions != sorted(set(versions), reverse=True):
        raise SystemExit("Release history must match the package version and list unique versions newest first.")
    if not releases[0].get("date") or not all(item.get("title") and item.get("changes") for item in releases):
        raise SystemExit("Include the latest release date and describe every release.")

    if args.base:
        diff_range = [args.base, args.head] if args.head else [args.base]
        changed = set(git("diff", "--name-only", *diff_range, "--").splitlines())
        runtime = {path for path in changed if path.startswith("app/") and path != HISTORY}
        if runtime or changed & {"requirements.txt", "start.ps1", ".env.example"}:
            previous = load_file(PACKAGE, args.base)["project"]["version"]
            if version_key(current) <= version_key(previous) or HISTORY not in changed:
                raise SystemExit("Runtime changes require a version increment and a release history entry.")
            if SYSTEM_GUIDE not in changed:
                raise SystemExit("Update the in-app System Documentation for runtime changes.")
            user_changes = runtime - {SYSTEM_GUIDE, "app/templates/versions.html"}
            if (user_changes & PUBLIC_WORKFLOWS or
                    any(path.startswith(("app/templates/", "app/static/")) for path in user_changes)):
                if not changed & USER_GUIDES:
                    raise SystemExit("Update the in-app User Manual or the affected Audit Task Guide.")

    print(f"Release metadata and documentation checks passed for {current}.")


if __name__ == "__main__":
    main()
