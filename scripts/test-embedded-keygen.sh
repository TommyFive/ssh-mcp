#!/bin/sh
# Exercise the installer fragment without touching service or account files.
set -eu
umask 077
app=$PWD
m=$(mktemp -d)
r=$m/app
mkdir -p "$r/runtime/bin"
ln -s "$(command -v node)" "$r/runtime/bin/node"
ln -s "$app/node_modules" "$r/node_modules"
c=$m/config
mode=--resume-keygen
mkdir "$c"
printf 'retained fixture\n' > "$c/id_ed25519"
printf "public fixture\n" > "$c/id_ed25519.pub"
sed -n '/^pair=$(mktemp /,/^mv .*id_ed25519.pub"$/p' deploy/embedded/install.sh > "$m/generate.sh"
. "$m/generate.sh"
grep -qx 'retained fixture' "$m/previous-key/id_ed25519"
grep -qx "public fixture" "$m/previous-key/id_ed25519.pub"
test -s "$c/id_ed25519.pub"
test -s "$c/id_ed25519"
echo 'Embedded identity generated and previous identity preserved'
