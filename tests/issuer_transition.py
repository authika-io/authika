"""Exercise a cold upgrade and rollback of the synthetic, in-memory issuer."""
import sys

from oidc import grant, request
from sdk_live import local_issuer


def exercise(previous, candidate):
    if not __debug__:
        raise RuntimeError("Run without Python optimization")
    prior = []
    for binary in (previous, candidate, previous):
        with local_issuer(binary):
            for realm, tokens, pending in prior:
                path = "/" + realm
                request(path + "/userinfo", bearer=tokens["access_token"], status=401)
                refresh = dict(client_id=pending["client_id"], grant_type="refresh_token",
                               refresh_token=tokens["refresh_token"])
                request(path + "/token", refresh, status=400, error="invalid_grant")
                request(path + "/token", pending, status=400, error="invalid_grant")

            for realm, foreign in (("east", "west"), ("west", "east")):
                form, _ = grant(realm)
                tokens = request(f"/{realm}/token", form)
                request(f"/{realm}/userinfo", bearer=tokens["access_token"])
                request(f"/{foreign}/userinfo", bearer=tokens["access_token"], status=401)
                pending, _ = grant(realm)
                prior.append((realm, tokens, pending))
    print("Both realms rejected stale grants after restart and rollback. Fresh logins passed.")


if __name__ == "__main__":
    exercise(*sys.argv[1:])
