#!/usr/bin/env bash
# Encrypted, signed backups of one database. Requires Bash, OpenSSL 3 and PostgreSQL clients.
# The backup host needs the recipient certificate and signing key, never the decryption key.
set -euo pipefail
export LC_ALL=C TZ=UTC
umask 077
here=$(cd "$(dirname "$0")" && pwd)

fail() {
    echo "Backup: $1" >&2
    exit "${2:-1}"
}

usage() {
    cat >&2 <<'TEXT'
Usage: PGDATABASE=NAME backup.sh create DIRECTORY RECIPIENT_CERT SIGNING_KEY
       backup.sh verify SET PUBLIC_KEY TRUSTED_SPKI_SHA256
       PGDATABASE=EMPTY backup.sh restore SET PUBLIC_KEY TRUSTED_SPKI_SHA256 RECIPIENT_CERT DECRYPTION_KEY
       backup.sh prune DIRECTORY PUBLIC_KEY TRUSTED_SPKI_SHA256 KEEP_DAYS KEEP_COUNT
TEXT
    exit 2
}

hash_file() {
    local line
    line=$(openssl dgst -sha256 -r < "$1")
    echo "${line%% *}"
}

field() {
    # Exactly one occurrence, or nothing usable.
    local value
    value=$(sed -n "s/^$2=//p" "$1")
    [[ -n $value && $value != *$'\n'* ]] || fail "manifest lacks $2"
    echo "$value"
}

query() {
    psql -X -w -v ON_ERROR_STOP=1 -At -c "$1"
}

ledger() {
    query "SELECT coalesce(string_agg(version || ':' || sha256, ',' ORDER BY version), 'none')
           FROM public.authika_migrations"
}

# Set names sort by time. Refuse anything the create command cannot produce.
set_name() {
    [[ $(basename "$1") =~ ^[0-9]{8}T[0-9]{6}Z$ && -d $1 && ! -L $1 ]]
}

verify() {
    set_name "$1" || fail 'not a backup set'
    bash "$here/verify-artifact.sh" "$1/manifest" "$1/manifest.sig" "$2" "$3" >/dev/null || fail 'untrusted manifest'
    [[ $(field "$1/manifest" format) == 1 ]] || fail 'unsupported format'
    [[ $(field "$1/manifest" created) == "$(basename "$1")" ]] || fail 'manifest belongs to another set'
    [[ $(hash_file "$1/archive.cms") == "$(field "$1/manifest" archive_sha256)" ]] || fail 'archive was altered'
}

create() {
    local root=$1 cert=$2 key=$3 stamp
    [[ -d $root && -r $cert && -r $key ]] || fail 'missing directory, certificate or signing key'
    openssl x509 -in "$cert" -noout -checkend 0 >/dev/null || fail 'recipient certificate expired'
    exec 9> "$root/.lock"
    flock -n 9 || fail 'another backup is running'
    work=$(mktemp -d "$root/.partial.XXXXXX")
    trap 'rm -rf "$work"' EXIT
    stamp=$(date +%Y%m%dT%H%M%SZ)
    [[ ! -e $root/$stamp ]] || fail 'this set already exists'
    # Plaintext only passes through pipes. tee hashes the archive for the restore check.
    pg_dump -w -Fc --no-owner --no-privileges \
        | tee >(openssl dgst -sha256 -r > "$work/plain.sum") \
        | openssl cms -encrypt -binary -stream -outform DER -aes-256-gcm \
            -recip "$cert" -keyopt rsa_padding_mode:oaep -keyopt rsa_oaep_md:sha256 \
            > "$work/archive.cms"
    local plain
    # The digest writer may finish just after the pipeline.
    for _ in {1..100}; do
        [[ -s $work/plain.sum ]] && break
        sleep 0.1
    done
    plain=$(cut -d ' ' -f 1 "$work/plain.sum")
    [[ $plain =~ ^[0-9a-f]{64}$ ]] || fail 'archive digest unavailable'
    {
        echo 'format=1'
        echo "created=$stamp"
        echo "database=$(query 'SELECT current_database()')"
        echo "migrations=$(ledger)"
        echo "archive_sha256=$(hash_file "$work/archive.cms")"
        echo "plaintext_sha256=$plain"
    } > "$work/manifest"
    rm "$work/plain.sum"
    openssl dgst -sha256 -sign "$key" -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:digest \
        -sigopt rsa_mgf1_md:sha256 -out "$work/manifest.sig" "$work/manifest"
    sync "$work/archive.cms" "$work/manifest" "$work/manifest.sig"
    # A set becomes visible only once complete.
    mv -T "$work" "$root/$stamp"
    trap - EXIT
    echo "$root/$stamp"
}

restore() {
    local set=$1 cert=$4 key=$5
    verify "$set" "$2" "$3"
    [[ $(query "SELECT count(*) FROM pg_class WHERE relnamespace='public'::regnamespace") == 0 ]] \
        || fail 'restore target is not empty'
    work=$(mktemp -d)
    trap 'rm -rf "$work"' EXIT
    # OpenSSL can emit plaintext before it authenticates the end. Never pipe it into a database.
    openssl cms -decrypt -binary -inform DER -in "$set/archive.cms" -recip "$cert" -inkey "$key" \
        -out "$work/archive" 2>/dev/null || fail 'decryption failed'
    [[ $(hash_file "$work/archive") == "$(field "$set/manifest" plaintext_sha256)" ]] \
        || fail 'decrypted archive does not match'
    pg_restore -w --single-transaction --exit-on-error --no-owner --no-privileges \
        -d "${PGDATABASE:?}" < "$work/archive"
    [[ $(ledger) == "$(field "$set/manifest" migrations)" ]] || fail 'restored migration history differs'
    echo 'Restored. Reapply later deletions and revocations before serving traffic.'
}

prune() {
    local root=$1 days=$4 count=$5 cutoff set kept=0 bad=0
    [[ -d $root && $days =~ ^[1-9][0-9]{0,3}$ && $count =~ ^[1-9][0-9]{0,2}$ ]] || usage
    exec 9> "$root/.lock"
    flock -n 9 || fail 'another backup is running'
    cutoff=$(date -d "$days days ago" +%Y%m%dT%H%M%SZ)
    # Newest first. Only verified sets count towards the minimum or may be removed.
    while IFS= read -r set; do
        if ! (verify "$set" "$2" "$3") 2>/dev/null; then
            echo "Kept unverified $(basename "$set")" >&2
            bad=1
        elif ((kept < count)) || [[ ! $(basename "$set") < $cutoff ]]; then
            kept=$((kept + 1))
        elif [[ -e $set/hold ]]; then
            echo "Kept held $(basename "$set")"
        else
            rm -r -- "$set"
            echo "Removed $(basename "$set")"
        fi
    done < <(find "$root" -mindepth 1 -maxdepth 1 -type d -name '[0-9]*Z' | sort -r)
    ((bad == 0)) || fail 'unverified sets need investigation'
}

[[ $# -gt 0 ]] || usage
command=$1
shift
case $command in
    create) [[ $# == 3 ]] || usage; : "${PGDATABASE:?Set PGDATABASE}"; create "$@" ;;
    verify) [[ $# == 3 ]] || usage; verify "$@"; echo 'Backup set verified' ;;
    restore) [[ $# == 5 ]] || usage; : "${PGDATABASE:?Set PGDATABASE}"; restore "$@" ;;
    prune) [[ $# == 5 ]] || usage; prune "$@" ;;
    *) usage ;;
esac
