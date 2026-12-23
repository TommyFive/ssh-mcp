#!/bin/sh
# Local acceptance only. Only the existing local SSH listener may be probed.
set -eu
base=/opt/ssh-mcp
r=$base/current
main=${1:?local IPv4 address required}
ss -lnt | awk -v addr="$main" '$4 == addr ":22" {ok=1} END {exit !ok}'
ip -4 addr show | awk -v addr="$main" '$1=="inet" {split($2,a,"/"); if(a[1]==addr)ok=1} END {exit !ok}'
listeners=$(ss -lnt)
if echo "$listeners" | grep -E ':(2222|3000)[[:space:]]'; then exit 1; fi
check_listener() {
    ss -lnt | awk -v port="$1" '$4 ~ ":" port "$" {n++; if($4=="127.0.0.1:" port)ok=1} END{exit !(ok && n==1)}'
}
baseline() {
    ss -lnt | awk -v addr="$main" '$4 == addr ":22" {print $4}'
    for svc in wan-watchdog gre-backhaul-watchdog; do
        echo "$svc"
        ubus call service list "{\"name\":\"$svc\"}" | awk '/"running"|"pid"/'
    done
    # Print only process IDs and names, never command lines or environment.
    for f in /proc/[0-9]*/comm; do
        IFS= read -r name 2>/dev/null < "$f" || continue
        case "$name" in *wan-watch*|*gre-backhaul*) echo "$f $name";; esac
    done
}
before=$(baseline)
printf '%s\n' "$before"
trap 'sh "$r/embedded/rollback.sh"' EXIT
trap 'exit 1' INT TERM HUP
/etc/init.d/mcp-viewer start
sleep 2
check_listener 2222
dropbearkey -y -f /etc/dropbear/dropbear_ed25519_host_key | awk '/^ssh-ed25519 / {print $2}' | \
timeout 25 ujail -c -U sshmcp -G sshmcp -E -i -- /bin/ash -c '
    [ "$(id -u)" = 791 ] && [ "$(id -g)" = 791 ] || exit 1
    export LD_LIBRARY_PATH=/opt/ssh-mcp/current/runtime/lib
    exec /opt/ssh-mcp/current/runtime/bin/node /opt/ssh-mcp/current/embedded/probe.cjs "$1"
' probe "$main"
/etc/init.d/ssh-mcp start
for i in 1 2 3 4 5 6 7 8 9 10; do
    sleep 1
    if curl --noproxy '*' -fs --max-time 2 http://127.0.0.1:3000/health >/dev/null; then break; fi
done
check_listener 3000
curl --noproxy '*' -fsS --max-time 3 http://127.0.0.1:3000/health >/dev/null
url=http://127.0.0.1:3000/
code=$(curl --noproxy '*' -sS --max-time 3 -o /dev/null -w '%{http_code}' -H 'Authorization: Bearer invalid' -d '{}' "$url")
[ "$code" = 401 ]
acceptance() {
    timeout 45 ujail -c -U sshmcp -G sshmcp -E -i -- /bin/ash -c '
        [ "$(id -u)" = 791 ] && [ "$(id -g)" = 791 ] || exit 1
        export LD_LIBRARY_PATH=/opt/ssh-mcp/current/runtime/lib
        exec /opt/ssh-mcp/current/runtime/bin/node /opt/ssh-mcp/current/embedded/acceptance.mjs
    ' &
    test_pid=$!
    while kill -0 "$test_pid" 2>/dev/null; do
        awk 'FNR==1{target=0} /^Uid:/ {target=($2==791 || $2==792)} /^VmRSS:/ && target {print FILENAME, $2, "KiB"}' /proc/[0-9]*/status 2>/dev/null || :
        head -n 1 /proc/loadavg
        sleep 1
    done
    wait "$test_pid"
}
acceptance
for service in mcp-viewer ssh-mcp; do
    /etc/init.d/"$service" restart
    sleep 2
done
check_listener 2222
check_listener 3000
acceptance
sh "$r/embedded/rollback.sh"
trap - EXIT INT TERM HUP
after=$(baseline)
printf '%s\n' "$after"
[ "$before" = "$after" ] || { echo "Listener or watchdog baseline changed. Review required."; exit 1; }
echo "Local acceptance and stop verified. No tunnel started."
