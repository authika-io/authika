#!/usr/bin/env bash
# Disposable synthetic drill. Client commands run inside an isolated container.
set -euo pipefail
cd "$(dirname "$0")/../.."
umask 077
work=$(mktemp -d)
id=$(docker run --network none -d -e POSTGRES_PASSWORD=fixture-only postgres:17-alpine@sha256:84962f84a57fd2e6333de040999ad81cb6497e10bbf428579955fec06c5db325)
trap 'docker rm -fv "$id" >/dev/null; rm -rf "$work"' EXIT
for attempt in {1..60}; do
    if docker exec "$id" pg_isready -h 127.0.0.1 -U postgres >/dev/null; then break; fi
    sleep 1
done
mkdir "$work/bin" "$work/sets"
for tool in psql pg_dump pg_restore; do
    printf '#!/bin/sh\nexec docker exec -i -e PGUSER=postgres -e PGDATABASE %s %s "$@"\n' "$id" "$tool" > "$work/bin/$tool"
    chmod 700 "$work/bin/$tool"
done
export PATH="$work/bin:$PATH"
in_db() {
    PGDATABASE=$1 psql -X -v ON_ERROR_STOP=1 -At "${@:2}"
}
reject() {
    local message=$1
    shift
    if "$@" > "$work/log" 2>&1; then
        echo "Unexpected success, wanted: $message" >&2
        exit 1
    fi
    grep -Fq "$message" "$work/log" || { cat "$work/log" >&2; exit 1; }
    echo "Rejected with: $message"
}
backup() {
    bash tools/backup.sh "$@"
}

for name in recipient other; do
    openssl req -x509 -newkey rsa:3072 -nodes -days 2 -subj "/CN=synthetic-$name" \
        -keyout "$work/$name.key" -out "$work/$name.crt" 2>/dev/null
done
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "$work/sign.key" 2>/dev/null
openssl pkey -in "$work/sign.key" -pubout -out "$work/sign.pem"
pin=$(openssl pkey -pubin -in "$work/sign.pem" -outform DER | openssl dgst -sha256 -r | cut -d ' ' -f 1)

in_db postgres -c 'CREATE DATABASE original' -c 'CREATE DATABASE restored' >/dev/null
docker exec "$id" mkdir /tmp/tools
docker cp -q tools/migrate.sh "$id:/tmp/tools/migrate.sh"
docker cp -q migrations "$id:/tmp/migrations"
docker exec -e PGUSER=postgres -e PGDATABASE=original "$id" sh /tmp/tools/migrate.sh >/dev/null
in_db original >/dev/null <<'SQL'
INSERT INTO realms(id,slug) SELECT ('50000000-0000-4000-8000-00000000000'||n)::uuid, s
FROM (VALUES (1,'east'),(2,'west')) v(n,s);
INSERT INTO users(realm_id,id,login)
SELECT id,'60000000-0000-4000-8000-000000000001','marker-'||slug FROM realms;
SQL
rows="SELECT to_jsonb(r) FROM realms r ORDER BY id; SELECT to_jsonb(u) FROM users u ORDER BY realm_id,id"
expected=$(in_db original -c "$rows")

export PGDATABASE=original
set=$(backup create "$work/sets" "$work/recipient.crt" "$work/sign.key")
backup verify "$set" "$work/sign.pem" "$pin"
test "$(stat -c %a "$set/archive.cms")" = 600
# Synthetic markers in the source must not be readable in the stored set.
if grep -raqE 'marker-(east|west)|CREATE TABLE' "$set"; then echo 'Plaintext in backup' >&2; exit 1; fi

export PGDATABASE=restored
restore=(backup restore "$set" "$work/sign.pem" "$pin")
reject 'decryption failed' "${restore[@]}" "$work/other.crt" "$work/other.key"
reject 'untrusted manifest' backup restore "$set" "$work/sign.pem" "$(printf '0%.0s' {1..64})" "$work/recipient.crt" "$work/recipient.key"
cp -r "$set" "$work/copy"
printf 'x' | dd of="$set/archive.cms" bs=1 seek=900 conv=notrunc status=none
reject 'archive was altered' "${restore[@]}" "$work/recipient.crt" "$work/recipient.key"
sed -i "s/^archive_sha256=.*/archive_sha256=$(sha256sum < "$set/archive.cms" | cut -d ' ' -f 1)/" "$set/manifest"
reject 'untrusted manifest' "${restore[@]}" "$work/recipient.crt" "$work/recipient.key"
rm -r "$set"
cp -r "$work/copy" "$set"
test "$(in_db restored -c "SELECT count(*) FROM pg_class WHERE relnamespace='public'::regnamespace")" = 0
"${restore[@]}" "$work/recipient.crt" "$work/recipient.key"
test "$(in_db restored -c "$rows")" = "$expected"
reject 'restore target is not empty' "${restore[@]}" "$work/recipient.crt" "$work/recipient.key"

# A failed dump or a missing key must not leave a usable or partial set behind.
# Sets are named by the second. A fast run would otherwise hit the duplicate-name check first.
while [[ $(date -u +%Y%m%dT%H%M%SZ) == "$(basename "$set")" ]]; do sleep 0.1; done
export PGDATABASE=missing
reject 'does not exist' backup create "$work/sets" "$work/recipient.crt" "$work/sign.key"
export PGDATABASE=original
reject 'missing directory, certificate or signing key' backup create "$work/sets" "$work/recipient.crt" "$work/absent.key"
(
    flock -n 8
    reject 'another backup is running' backup create "$work/sets" "$work/recipient.crt" "$work/sign.key"
) 8> "$work/sets/.lock"
test "$(find "$work/sets" -mindepth 1 -maxdepth 1 -type d | wc -l)" = 1

# Re-sign copies with old timestamps to exercise retention without waiting.
aged() {
    local stamp
    stamp=$(date -u -d "$1 days ago" +%Y%m%dT%H%M%SZ)
    cp -r "$set" "$work/sets/$stamp"
    sed -i "s/^created=.*/created=$stamp/" "$work/sets/$stamp/manifest"
    openssl dgst -sha256 -sign "$work/sign.key" -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:digest \
        -sigopt rsa_mgf1_md:sha256 -out "$work/sets/$stamp/manifest.sig" "$work/sets/$stamp/manifest"
    echo "$work/sets/$stamp"
}
old=$(aged 60)
held=$(aged 50)
bad=$(aged 45)
recent=$(aged 5)
touch "$held/hold"
echo tampered >> "$bad/manifest"
prune=(backup prune "$work/sets" "$work/sign.pem" "$pin")
reject 'unverified sets need investigation' "${prune[@]}" 30 1
test ! -e "$old" -a -e "$held" -a -e "$bad" -a -e "$recent" -a -e "$set"
rm -r "$bad"
# Everything verified is past the window, yet the newest sets must survive.
reject 'Usage' "${prune[@]}" 0 0
rm -r "$set"
"${prune[@]}" 1 1
test -e "$recent" -a -e "$held"
echo 'Encrypted backup, restore, tamper rejection, locking and retention passed'
