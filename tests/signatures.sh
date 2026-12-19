#!/usr/bin/env bash
# Only disposable, synthetic data is signed here.
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
verify() {
    bash tools/verify-artifact.sh "$@"
}
reject() {
    local scenario=$1
    shift
    if verify "$@" > "$work/log" 2>&1; then
        echo "Verification unexpectedly succeeded for $scenario" >&2
        exit 1
    fi
    echo "Rejected $scenario"
}

printf 'synthetic artifact\n' > "$work/artifact"
for identity in trusted other; do
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$work/$identity.key" 2>"$work/keygen.log" || { cat "$work/keygen.log" >&2; exit 1; }
    openssl pkey -in "$work/$identity.key" -pubout -out "$work/$identity.pem"
    openssl dgst -sha256 -sign "$work/$identity.key" \
        -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:digest \
        -sigopt rsa_mgf1_md:sha256 -out "$work/$identity.sig" "$work/artifact"
done
key=$work/trusted.pem
sig=$work/trusted.sig
artifact=$work/artifact
digest=$(openssl pkey -pubin -in "$key" -outform DER | openssl dgst -sha256 -r)
pin=${digest%% *}
verify "$artifact" "$sig" "$key" "$pin"
reject 'substituted key and matching signature' "$artifact" "$work/other.sig" "$work/other.pem" "$pin"
reject 'wrong signature' "$artifact" "$work/other.sig" "$key" "$pin"
reject 'missing signature' "$artifact" "$work/missing" "$key" "$pin"
reject 'missing key' "$artifact" "$sig" "$work/missing" "$pin"
reject 'missing artifact' "$work/missing" "$sig" "$key" "$pin"
reject 'missing pin' "$artifact" "$sig" "$key" ''
printf 'modified\n' >> "$artifact"
reject 'tampered artifact' "$artifact" "$sig" "$key" "$pin"
