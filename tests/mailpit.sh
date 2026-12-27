#!/usr/bin/env bash
# Send synthetic mail to disposable Mailpit servers with TLS and authentication.
# Set MAILPIT_BIN to use a local binary instead of the pinned Compose image.
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
pids=()
containers=()
finish() {
  status=$?
  if [ "$status" -ne 0 ]; then cat "$work"/*.log 2>/dev/null || true; fi
  for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
  for name in "${containers[@]}"; do docker rm -f "$name" >/dev/null 2>&1 || true; done
  rm -rf "$work"
  exit "$status"
}
trap finish EXIT

# Every key is created for this run and removed afterwards.
authority() {
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
    -subj "/CN=synthetic $1" -keyout "$work/$1.key" -out "$work/$1.pem" 2>/dev/null
  openssl x509 -in "$work/$1.pem" -outform der -out "$work/$1.der"
}
certificate() {
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -subj "/CN=$2" -keyout "$work/$1.key" -out "$work/$1.csr" 2>/dev/null
  printf 'subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n' \
    "$2" > "$work/$1.ext"
  openssl x509 -req -in "$work/$1.csr" -CA "$work/ca.pem" -CAkey "$work/ca.key" \
    -set_serial "0x$(openssl rand -hex 8)" -days 2 -extfile "$work/$1.ext" \
    -out "$work/$1.pem" 2>/dev/null
}
authority ca
authority other
certificate good localhost
certificate wrong other.example.test
echo 'synthetic-user:synthetic-password' > "$work/users"
chmod -R a+rX "$work"

image=$(sed -n 's/^ *image: \(axllent\/mailpit:.*\)$/\1/p' compose.yaml)
start() {
  local name=$1 smtp=$2 web=$3 files=/fixture
  shift 3
  if [ -n "${MAILPIT_BIN:-}" ]; then files=$work; fi
  local options=(--disable-version-check --smtp "127.0.0.1:$smtp" --listen "127.0.0.1:$web")
  options+=("${@//@/$files}")
  if [ -n "${MAILPIT_BIN:-}" ]; then
    "$MAILPIT_BIN" "${options[@]}" > "$work/$name.log" 2>&1 &
    pids+=("$!")
  else
    containers+=("authika-mailpit-$name-$$")
    docker run -d --name "authika-mailpit-$name-$$" --network host \
      -v "$work:/fixture:ro" "$image" "${options[@]}" >/dev/null
  fi
}
smtp_tls=(--smtp-auth-file @/users --smtp-tls-cert @/good.pem --smtp-tls-key @/good.key)
start starttls 21025 28025 --smtp-require-starttls "${smtp_tls[@]}"
start implicit 21026 28026 --smtp-require-tls "${smtp_tls[@]}"
start plain 21027 28027 --ui-tls-cert @/good.pem --ui-tls-key @/good.key
start wrong 21028 28028 --smtp-require-tls --smtp-tls-cert @/wrong.pem \
  --smtp-tls-key @/wrong.key --ui-tls-cert @/wrong.pem --ui-tls-key @/wrong.key

fetch() {
  curl --silent --show-error --fail --max-time 5 --cacert "$work/ca.pem" \
    --noproxy '*' --connect-to "other.example.test:28028:127.0.0.1:28028" "$1"
}
origins=(http://localhost:28025 http://localhost:28026 https://localhost:28027
  https://other.example.test:28028)
for origin in "${origins[@]}"; do
  for attempt in $(seq 1 30); do
    if fetch "$origin/readyz" >/dev/null 2>&1; then break; fi
    if [ "$attempt" -eq 30 ]; then echo "Mailpit did not start: $origin" >&2; exit 1; fi
    sleep 0.5
  done
done

MAILPIT_CA="$work/ca.der" MAILPIT_OTHER_CA="$work/other.der" MAILPIT_STARTTLS=21025 \
MAILPIT_TLS=21026 MAILPIT_PLAIN=21027 MAILPIT_HTTPS=28027 MAILPIT_WRONG_NAME=21028 \
MAILPIT_WRONG_HTTPS=28028 \
  cargo test --locked -p iam-core --lib notifications:: -- --ignored --test-threads=1

# Rejected attempts must not have delivered anything.
index=0
for expected in 1 1 2 0; do
  fetch "${origins[$index]}/api/v1/messages" > "$work/messages.json"
  python3 - "$work/messages.json" "$expected" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as stream:
    messages = json.load(stream)["messages"]
assert len(messages) == int(sys.argv[2]), f"{len(messages)} messages, expected {sys.argv[2]}"
for message in messages:
    if message["Subject"] != "HTTPS":
        assert message["Subject"] == "Votre mot de passe a été modifié", message["Subject"]
        assert message["From"]["Address"] == "notices@example.test"
        assert [to["Address"] for to in message["To"]] == ["user@example.test"]
        assert "Votre mot de passe a été modifié" in message["Snippet"]
PY
  index=$((index + 1))
done
echo 'Mailpit TLS, authentication and delivery checks passed'
