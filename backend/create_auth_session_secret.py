"""Print a strong random secret for signing workspace login sessions."""

import secrets


if __name__ == "__main__":
    print(secrets.token_urlsafe(48))
