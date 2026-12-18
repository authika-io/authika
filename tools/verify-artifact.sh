#!/usr/bin/env bash
# Offline verification of one detached RSA-PSS signature. No trust discovery.
set -euo pipefail
export LC_ALL=C
if [[ $# != 4 ]]; then
    echo 'Usage: verify-artifact.sh ARTIFACT SIGNATURE PUBLIC_KEY_PEM TRUSTED_SPKI_SHA256' >&2
    exit 2
fi
artifact=$1
signature=$2
public_key=$3
pin=$4
if [[ ! $pin =~ ^[0-9a-f]{64}$ ]]; then
    echo 'Expected a trusted lowercase SHA-256 fingerprint' >&2
    exit 2
fi
for file in "$artifact" "$signature" "$public_key"; do
    if [[ ! -f $file || ! -s $file || ! -r $file ]]; then
        echo 'Missing, empty or unreadable verification input' >&2
        exit 1
    fi
done

umask 077
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# Parse only RSA public keys. Verify with the same bytes whose digest was pinned.
openssl rsa -pubin -in "$public_key" -pubout -outform DER -out "$work/key.der"
digest=$(openssl dgst -sha256 -r < "$work/key.der")
if [[ ${digest%% *} != "$pin" ]]; then
    echo 'Untrusted public key fingerprint' >&2
    exit 1
fi
openssl dgst -sha256 -keyform DER -verify "$work/key.der" \
    -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:digest \
    -sigopt rsa_mgf1_md:sha256 -signature "$signature" < "$artifact"
