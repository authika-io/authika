"""Read a single synthetic login from stdin. Never echo the credentials."""
import asyncio
import json
import sys

from authika import Login, VerificationError


async def run():
    data = json.load(sys.stdin)
    login = Login(data["issuer"], data["audience"], data["jwks"], data["nonce"])
    tokens = data["id_token"], data["access_token"]
    subject = await login.verify_async(*tokens)
    if subject != data["issuer"].rsplit("/", 1)[1] + "-alice":
        raise RuntimeError("unexpected subject")
    try:
        login.verify(*tokens)
    except VerificationError:
        print("Python verification, UserInfo and replay checks passed")
        return
    raise RuntimeError("replay accepted")


if __name__ == "__main__":
    asyncio.run(run())
