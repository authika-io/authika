#!/bin/sh
# Runs inside the pinned Alpine builder. Never copy a dynamic binary into scratch.
set -eu
binary=target/release/authika-server
readelf -l -d "$binary" > /tmp/elf.txt
if grep -Eq 'INTERP|NEEDED' /tmp/elf.txt; then
    echo "Expected a static server" >&2
    exit 1
fi

mkdir -p /runtime/etc /runtime/lib/apk/db
cp -L /etc/os-release /etc/alpine-release /runtime/etc/
# Preserve the original records for libc, static archives, compiler runtime
# and OS identification. No package manager or shared objects are shipped.
db=/runtime/lib/apk/db/installed
awk 'BEGIN { RS=""; ORS="\n\n" }
     /\nP:(alpine-release|musl|musl-dev|gcc|libgcc)\n/ { print }' /lib/apk/db/installed > "$db"
for package in musl musl-dev gcc libgcc; do
    grep -qx "P:$package" "$db"
done
printf '%s\n' 'authika:x:65532:65532:Authika:/:/nonexistent' > /runtime/etc/passwd
printf '%s\n' 'authika:x:65532:' > /runtime/etc/group
