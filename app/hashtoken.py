"""Make an API token and its hash for API_TOKENS / API_ACCESS_ADMIN_TOKENS / GUEST_LOOKUP_TOKENS.

Usage: python -m app.hashtoken            (new random token)
       python -m app.hashtoken <token>    (hash a token you already have)

Put the `sha256:...` line in .env and give the token itself to the client (Home Assistant). The portal
only keeps the hash, so reading .env does not reveal a usable token.
"""

import secrets
import sys

from .security import hash_token

if __name__ == "__main__":
    token = sys.argv[1] if len(sys.argv) > 1 else secrets.token_urlsafe(32)
    if len(token) < 32:
        sys.exit("Use a random token of at least 32 characters; a short one can be guessed from its hash.")
    print(f"token (for the client): {token}")
    print(f"hash  (for .env):       {hash_token(token)}")
