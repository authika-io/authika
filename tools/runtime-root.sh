#!/bin/sh
# Runs only inside the pinned Debian Bookworm packaging stage.
set -eu
case "$(dpkg --print-architecture)" in
    amd64) arch=x86_64-linux-gnu; loader=/lib64/ld-linux-x86-64.so.2 ;;
    arm64) arch=aarch64-linux-gnu; loader=/lib/ld-linux-aarch64.so.1 ;;
    *) echo "Unsupported runtime architecture" >&2; exit 1 ;;
esac
mkdir /runtime
cd /
cp -L --parents "$loader" /lib/"$arch"/libc.so.6 /lib/"$arch"/libm.so.6 \
    /lib/"$arch"/libgcc_s.so.1 /etc/os-release /etc/debian_version /runtime
mkdir -p /runtime/var/lib/dpkg
set -- base-files libc6 libgcc-s1 gcc-12-base
dpkg-query -s "$@" > /runtime/var/lib/dpkg/status
for package do
    cp -L --parents "/usr/share/doc/$package/copyright" /runtime
done
cp -r --parents /usr/share/common-licenses /runtime
printf '%s\n' 'authika:x:65532:65532:Authika:/:/nonexistent' > /runtime/etc/passwd
printf '%s\n' 'authika:x:65532:' > /runtime/etc/group
