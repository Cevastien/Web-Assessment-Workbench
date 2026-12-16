"""Create a private local Docker environment using only Python's standard library."""
import argparse
import getpass
import importlib.util
from pathlib import Path
import re
import secrets

ROOT = Path(__file__).resolve().parents[1]
DEMO_USERNAME = "admin"
DEMO_PASSWORD = "n6HnbPxYtRFkx3hjohPBrr1XeRM"  # Public classroom demo, as documented.


def create_environment(destination: Path, demo: bool = False):
    if destination.exists():
        raise FileExistsError("The environment file already exists; it was not changed. Edit it or use the admin reset command in README.md.")
    if demo:
        username, password = DEMO_USERNAME, DEMO_PASSWORD
    else:
        username = input("Administrator username [admin]: ").strip() or DEMO_USERNAME
        if not re.fullmatch(r"[A-Za-z0-9_.-]{2,60}", username):
            raise ValueError("Use 2-60 letters, digits, dots, hyphens or underscores for the username.")
        password = getpass.getpass("Administrator password (12+ characters): ")
        if password != getpass.getpass("Confirm password: "):
            raise ValueError("Passwords do not match; no environment file was created.")
    spec = importlib.util.spec_from_file_location("setup_local_auth", ROOT / "backend/app/local_auth.py")
    auth = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(auth)
    db_password = secrets.token_hex(24)
    values = {
        "LOCAL_ADMIN_USERNAME": username,
        "LOCAL_ADMIN_PASSWORD_HASH": auth.password_hash(password),
        "AUTH_SESSION_SECRET": secrets.token_hex(32),
        "ASSESSMENT_DB_PASSWORD": db_password,
        "DATABASE_URL": f"postgresql://assessment:{db_password}@database:5432/assessment",
        "ZAP_API_KEY": secrets.token_hex(32),
        "MONITOR_INGEST_KEY": secrets.token_hex(32),
    }
    lines = (ROOT / ".env.example").read_text(encoding="utf-8").splitlines()
    rendered = [f"{line.partition('=')[0]}={values[line.partition('=')[0]]}" if line.partition('=')[0] in values else line for line in lines]
    destination.parent.mkdir(parents=True, exist_ok=True)
    # Exclusive creation also protects an environment created concurrently.
    with destination.open("x", encoding="utf-8", newline="\n") as stream:
        stream.write("\n".join(rendered) + "\n")
    try:
        destination.chmod(0o600)
    except OSError:
        pass  # Windows permissions are managed through the user's folder ACL.
    return username


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--demo", action="store_true", help="Use the public classroom login documented in README.md")
    parser.add_argument("--env-file", type=Path, default=ROOT / ".env")
    args = parser.parse_args()
    try:
        username = create_environment(args.env_file.resolve(), args.demo)
    except (FileExistsError, ValueError) as exc:
        parser.exit(1, str(exc) + "\n")
    print(f"Created {args.env_file.name} for local administrator {username}.")
    print("Generated separate database, session, scanner and monitoring secrets. No private values were printed.")
    print("Optionally set GROQ_API_KEY in this file, then run: docker compose up -d --build")


if __name__ == "__main__":
    main()
