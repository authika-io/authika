# Backups and point-in-time recovery (#289, #290)

Use both mechanisms. A daily encrypted export is portable and easy to verify.
Continuous log archiving limits data loss to the last archived segment.
Neither is enabled by default. Try them only with synthetic data until the
[recovery gate](security/release-review.md) passes.

## Encrypted exports

[The tool](../tools/backup.sh) needs Bash, GNU coreutils, util-linux flock,
OpenSSL 3 and PostgreSQL client programs of the server's major version or later.
One set covers exactly one database, including all of its realms. It cannot
extract a single realm. Set the usual libpq variables, with
`PGSSLMODE=verify-full` for a remote server and a protected password file.

```sh
export PGDATABASE=authika
bash tools/backup.sh create /var/lib/authika-backup recipient.crt signing.key
bash tools/backup.sh verify "$SET" signing.pub "$SIGNING_SPKI_SHA256"
PGDATABASE=empty_target bash tools/backup.sh restore "$SET" signing.pub "$SIGNING_SPKI_SHA256" recipient.crt recipient.key
bash tools/backup.sh prune /var/lib/authika-backup signing.pub "$SIGNING_SPKI_SHA256" 30 7
```

- Each set holds an encrypted archive, a manifest and its signature. A set
  appears only when complete. Plaintext never touches the backup host's disk.
- The backup host cannot read its own backups. Keep the decryption key offline.
  Obtain the signing key fingerprint through a separate trusted channel.
- Restore checks the signature, ciphertext digest, decryption and plaintext
  digest before it contacts the target schema. It needs an empty database and
  loads everything in one transaction. It then compares the migration history.
- Prune removes verified sets older than the given days and always keeps the
  newest sets up to the given count. A file named `hold` inside a set prevents
  its removal. Unverified sets are kept and make the command fail.
- Copy sets to separate, versioned storage. The tool does no upload.

To schedule it, adapt the [service](../deploy/backup/authika-backup.service) and
[timer](../deploy/backup/authika-backup.timer). Alert when a run fails and when
the newest verified set is older than 26 hours. Restore a set every month.

## Log archiving

These server settings match the drill. Replace the copy command with a
reviewed archiver that encrypts segments and stores them off the host.

```text
wal_level = replica
archive_mode = on
archive_timeout = 300
archive_command = 'test ! -f /archive/%f && cp %p /archive/.%f && sync /archive/.%f && mv /archive/.%f /archive/%f'
```

With `archive_timeout` at 300 seconds, a lost server can cost about five
minutes of commits plus the archiving delay. Alert when
`pg_stat_archiver.last_failed_time` is newer than the last success. Take a
weekly `pg_basebackup` and check it with `pg_verifybackup`. Keep every segment
since the oldest base backup you retain.

To recover, copy the base backup to a new data directory. Set
`recovery_target_time` just before the damage, `recovery_target_action` and
`restore_command`, then create `recovery.signal`. PostgreSQL refuses to open if
it runs out of log before the target. Never remove the target to force it open.

## Repeat the drills

```sh
bash tests/postgres/backup.sh
bash tests/postgres/pitr.sh
```

Both use disposable containers and synthetic rows. The first covers a wrong
key, an untrusted signer, altered archives and manifests, a failed dump,
overlapping runs, retention and holds. The second deletes all users, recovers
to a recorded timestamp, rejects a missing segment, fences the old writer and
fails back to a rebuilt site.

Measured on 2026-12-27 on four shared cloud CPUs with a nearly empty database,
recovery took about 2.6 seconds from the damage to the first accepted write.
Failback stopped writes for about 0.8 seconds. Real times grow with database
size and log volume. They do not include detection, approval or routing.

## Remaining work

Off-host storage, archive encryption for log segments, alerting, an approved
recovery objective and a drill at production size are open. After any restore,
reapply later [erasures](privacy.md), disablements and revocations.
