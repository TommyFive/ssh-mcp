#!/bin/sh
set -eu
status=0
for service in ssh-mcp mcp-viewer; do
    /etc/init.d/"$service" stop || status=1
done
sleep 2
listeners=$(ss -lnt)
if echo "$listeners" | grep -E ':(2222|3000)[[:space:]]'; then exit 1; fi
[ "$status" = 0 ] || exit 1
echo 'Local services stopped. Accounts, keys and staged binaries retained.'
