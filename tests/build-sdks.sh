#!/usr/bin/env bash
set -euo pipefail
root=${1:?provide an empty SDK directory}
for name in js node python go php java rust; do
    bash tests/checkout-sdk.sh "$name" "$root/$name"
done
node --test "$root"/js/{index,store}.test.mjs "$root"/node/{index,flow,machine,admin}.test.mjs
python -B "$root/python/test_authika.py"
python -B "$root/python/test_flow.py"
python -B "$root/python/test_machine.py"
python -B "$root/python/test_admin.py"
(cd "$root/go" && go build -mod=readonly -o live ./cmd/live && go build -mod=readonly -o live-admin ./cmd/live-admin && go build -mod=readonly -o cases ./cmd/cases && go build -mod=readonly -o flow ./cmd/flow)
(cd "$root/php" && composer install --no-interaction --no-plugins --no-scripts --no-dev)
bash tests/java-verify.sh "$root/java"
(cd "$root/rust" && cargo build --locked --examples)
