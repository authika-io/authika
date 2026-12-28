# Production deployment guide (#300)

**Do not run Authika in production yet.** The [sign-in service](sign-in-service.md)
is off by default and has had no independent review. This guide prepares and tests the surrounding setup. The
[release gates](security/release-review.md) must pass first.

## Before you start

1. Verify the image digest, [inventory](security/sbom.md) and
   [signature](release-signing.md). Deploy by digest, never by a mutable tag.
2. Provide PostgreSQL 17 with TLS, a dedicated database and encrypted storage.
3. Choose names for four database logins. The migration owner changes the
   schema. The application reads and writes rows. The backup login only reads.
   The retention login deletes expired data.
4. Read the [sizing](sizing.md) and [backup](backup.md) pages.

## Secrets and TLS

- Store the database URL in a secret manager. Pass it as `AUTHIKA_DATABASE_URL`
  through the platform's secret mechanism, not in a command or an image.
- The server always verifies the database certificate and host name. It rejects
  any other `sslmode` at startup.
- The image contains no certificate authorities. Mount the authority that issued
  the database certificate and set `SSL_CERT_FILE` to its path.
- The server speaks plain HTTP. Put it behind a proxy that terminates TLS 1.2 or
  later on the same private network. Set header and body read deadlines and a
  request size limit there. Do not publish the server port.
- Keep `AUTHIKA_METRICS_BIND` on a private address. See [metrics](prometheus.md).

## Install

1. Take a [backup](backup.md) of an existing database and verify it.
2. Run the [migrations](migrations.md) as the migration owner.
3. Create the application login. Run
   `psql -v app=authika_app -f deploy/postgres/app-role.sql` as the owner. Repeat
   this after migrations that add tables.
   For [scheduled retention](privacy.md), create its login and run
   `psql -v retention=authika_retention -f deploy/postgres/retention-role.sql`.
   Repeat it if you install the demo account tables later. Then enable the timer.
   For [email](email-delivery.md), do the same with `email-role.sql` and start the worker.
4. Start the server with a read-only root, no capabilities and resource limits.

```sh
docker run -d --name authika --network private --read-only --cap-drop ALL \
  --security-opt no-new-privileges --memory 128m --pids-limit 64 \
  --env-file /run/secrets/authika.env -v /etc/authika/ca:/ca:ro \
  "$IMAGE_WITH_DIGEST"
```

5. Send traffic only while `/health/ready` returns 200. Restart on a failed
   `/health/live`. Do not restart on failed readiness, because the server
   reconnects when the database returns. Readiness does not check the schema.

## Upgrade and roll back

Follow [backward compatibility](backward-compatibility.md). Migrations only move
forward. Returning to an older schema means restoring a backup and losing later
writes. Rehearse on a restored copy first and record the result.

## Validate a disposable deployment

```sh
docker build -t authika:drill .
bash tests/deployment.sh authika:drill
```

The drill creates its own certificates, passwords, network and database and
removes them. It checks these results.

| Case | Expected |
|---|---|
| Verified TLS with the application login | Ready |
| Database stopped | Not ready, still live |
| Database back | Ready without a server restart |
| Untrusted authority, wrong host name or wrong password | Not ready, still live |
| Weak `sslmode` | Startup fails without printing the URL |
| Retention with its own login | Removes due data only in assigned realms and respects holds |
| Retention with the application login or without a policy | Fails and removes nothing |
| Application login deletes rows, creates tables or reads the migration history | Denied |

## Remaining work

High availability, proxy configuration, platform manifests, alerting and a
deployment with the sign-in service need separate evidence.
