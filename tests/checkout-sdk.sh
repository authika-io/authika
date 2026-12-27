#!/usr/bin/env bash
# Fetch a reviewed SDK into a fresh directory, never a floating branch.
set -euo pipefail
name=${1:?SDK name required}
dest=${2:?destination required}
case "$name" in js|node|python|go|php|java|rust) ;; *) exit 2 ;; esac
revision=$(awk -v name="$name" '$1 == name {print $2}' tests/sdk.lock)
[[ "$revision" =~ ^[0-9a-f]{40}$ ]]
mkdir "$dest"
git -C "$dest" init -q
git -C "$dest" fetch -q --depth=1 --no-tags "https://github.com/authika-io/authika-$name.git" "$revision"
git -C "$dest" checkout -q --detach "$revision"
test "$(git -C "$dest" rev-parse HEAD)" = "$revision"
