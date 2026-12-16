"""Set local admin credentials in a private env file without echoing passwords."""
import argparse
import getpass
from pathlib import Path
import shutil
from datetime import datetime
import re

from app.local_auth import password_hash


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--env-file", required=True)
    args = parser.parse_args()
    path = Path(args.env_file).resolve()
    username = input("Administrator username [admin]: ").strip() or "admin"
    if not re.fullmatch(r"[A-Za-z0-9_.-]{2,60}", username):
        raise SystemExit("Use 2–60 letters, digits, dots, hyphens, or underscores.")
    password = getpass.getpass("New administrator password (12+ characters): ")
    confirmation = getpass.getpass("Confirm password: ")
    if password != confirmation:
        raise SystemExit("Passwords do not match; nothing was changed.")
    encoded = password_hash(password)
    lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
    if path.exists():
        shutil.copy2(path, path.with_name(path.name + ".before-admin-" + datetime.now().strftime("%Y%m%d-%H%M%S")))
    updates = {"AUTH_MODE": "local", "LOCAL_ADMIN_USERNAME": username, "LOCAL_ADMIN_PASSWORD_HASH": encoded}
    present = set()
    for index, line in enumerate(lines):
        key = line.partition("=")[0]
        if key in updates:
            lines[index] = key + "=" + updates[key]
            present.add(key)
    lines.extend(key + "=" + value for key, value in updates.items() if key not in present)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("Administrator configured. Restart only the local frontend and backend. Password was not printed.")


if __name__ == "__main__":
    main()
