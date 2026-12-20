#!/usr/bin/env bash
set -euo pipefail
root=${1:?provide an empty SDK directory}
for name in js node python go php java; do
    bash tests/checkout-sdk.sh "$name" "$root/$name"
done
node --test "$root/js/index.test.mjs" "$root/node/index.test.mjs"
python -B "$root/python/test_authika.py"
(cd "$root/go" && go build -mod=readonly -o live ./cmd/live)
(cd "$root/php" && composer install --no-interaction --no-plugins --no-scripts --no-dev)
bash tests/java-verify.sh "$root/java"
