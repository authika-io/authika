#!/usr/bin/env bash
set -euo pipefail
fixture=$(mktemp -d)
trap 'rm -f "$fixture"/{mvn,sleep,attempts,delays,result}; rmdir "$fixture"' EXIT
cat > "$fixture/mvn" <<'STUB'
#!/usr/bin/env bash
set -eu
test "$*" = "-B verify"
echo run >> attempts
case "$SCENARIO" in
    recovered) test "$(wc -l < attempts)" -ne 2 || exit 0 ;;
    failed) echo '[ERROR] Contract test failed with HTTP Status: 429'; exit 3 ;;
    clean) exit 0 ;;
esac
echo '[ERROR] Could not transfer artifact fixture from/to central (https://repo.maven.apache.org/maven2): HTTP Status: 429'
exit 7
STUB
printf '%s\n' '#!/bin/sh' 'echo "$1" >> delays' > "$fixture/sleep"
chmod +x "$fixture/mvn" "$fixture/sleep"
check() {
    local status=0
    : > "$fixture/attempts"
    : > "$fixture/delays"
    PATH="$fixture:$PATH" SCENARIO="$1" bash tests/java-verify.sh "$fixture" > "$fixture/result" 2>&1 || status=$?
    test "$status" = "$2"
    test "$(wc -l < "$fixture/attempts")" = "$3"
    test "$(cat "$fixture/delays")" = "$4"
}
check clean 0 1 ''
check failed 3 1 ''
check recovered 0 2 30
check exhausted 7 3 $'30\n90'
echo 'Java verification retry checks passed'
