#!/usr/bin/env bash
# Try the Linux package: smoke_test.sh FOLDER
set -euo pipefail

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
tar -xzf "$1"/omerta-*-linux-*.tar.gz -C "$work" --strip-components=1
cd "$work"

export OMERTA_TEST_PW="smoke test password"
echo "hello from omerta" > plain.txt
for format in omerta age zip 7z gpg; do
  ./omerta encrypt -q --format "$format" --password-env OMERTA_TEST_PW -o "enc.$format" plain.txt
  ./omerta verify -q --password-env OMERTA_TEST_PW "enc.$format"
  ./omerta decrypt -q --password-env OMERTA_TEST_PW -o "out-$format" "enc.$format"
  grep -rq "hello from omerta" "out-$format"
done
./omerta licenses | grep -c "THIRD-PARTY NOTICES"

status=0
timeout 10 xvfb-run -a ./omerta-desktop || status=$?
test "$status" -eq 124 # Still running when the time was up.
echo "Package OK"
