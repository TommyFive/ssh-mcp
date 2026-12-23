#!/bin/sh
# Local acceptance only. Only the existing local SSH listener may be probed.
set -eu
umask 077
ulimit -c 0
cd /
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
# Keep only the service leader. Forked helpers can inherit the same comm.
# /proc/<pid>/stat field 22 is the start tick, protecting against PID reuse.
watch_identity() {
    svc=$1
    advertised=$2
    proc=$3
    count=0
    for f in "$proc"/[0-9]*/comm; do
        IFS= read -r name 2>/dev/null < "$f" || continue
        case "$svc:$name" in
            wan-watchdog:wan-watchdog*|gre-backhaul-watchdog:gre-backhaul*) ;;
            *) continue ;;
        esac
        IFS= read -r line 2>/dev/null < "${f%/*}/stat" || continue
        pid=${line%% *}
        [ "$f" = "$proc/$pid/comm" ] || continue
        case "$line" in "$pid ($name) "*) ;; *) continue ;; esac
        # Strip pid and comm. State, parent and start time are now 1, 2, 20.
        set -- ${line##*) }
        [ "$#" -ge 20 ] || continue
        case "$1" in Z|X|x|T|t) continue ;; esac
        if [ -n "$advertised" ]; then
            [ "$pid" = "$advertised" ] || continue
        else
            [ "$2" = 1 ] || continue
        fi
        identity="$svc pid=$pid start=${20}"
        count=$((count+1))
    done
    if [ "$count" != 1 ]; then
        echo "Cannot identify a unique live leader for $svc" >&2
        return 1
    fi
    echo "$identity"
}
baseline() {
    ss -lnt | awk -v addr="$main" '$4 == addr ":22" {print $4; found=1} END {exit !found}' || return 1
    for service_name in wan-watchdog gre-backhaul-watchdog; do
        state=$(ubus call service list "{\"name\":\"$service_name\"}" 2>/dev/null) || state=""
        advertised=$(printf '%s\n' "$state" | awk '/"pid":/ {gsub(/[^0-9]/,"",$2);print $2}')
        if printf '%s\n' "$state" | grep -Eq '"running":[[:space:]]*false'; then
            echo "$service_name reported stopped" >&2
            return 1
        fi
        watch_identity "$service_name" "$advertised" /proc || return 1
    done
}
# A UID, GID and no_new_privs alone do not enable a jail in procd.
# A root-private policy explicitly empties all five capability sets.
work=$(mktemp -d /tmp/mcp-probe.XXXXXX)
caps=$work/caps.json
printf '%s\n' '{"bounding":[],"effective":[],"permitted":[],"inheritable":[],"ambient":[]}' > "$caps"
run_probe() {
    limit=$1
    shift
    timeout "$limit" ujail -C "$caps" -c -U sshmcp -G sshmcp -E -i -- /bin/ash -c '
        set -eu
        export PATH=/usr/sbin:/usr/bin:/sbin:/bin
        [ "$(id -u)" = 791 ] && [ "$(id -g)" = 791 ] || exit 1
        grep -Eq "^NoNewPrivs:[[:space:]]+1$" /proc/self/status
        for field in CapInh CapPrm CapEff CapBnd CapAmb; do
            grep -Eq "^$field:[[:space:]]+0+$" /proc/self/status
        done
        export LD_LIBRARY_PATH=/opt/ssh-mcp/current/runtime/lib
        exec /opt/ssh-mcp/current/runtime/bin/node "$@"
    ' probe "$@"
}
echo 'Checking probe identity, capabilities and runtime before starting services'
run_probe 15 --version
before=$(baseline)
printf '%s\n' "$before"
started=viewer
cleanup() {
    if [ "$started" = viewer ]; then
        /etc/init.d/mcp-viewer stop
    else
        sh "$r/embedded/rollback.sh"
    fi
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP
/etc/init.d/mcp-viewer start
sleep 2
check_listener 2222
echo 'Checking restricted SSH and main listener rejection'
dropbearkey -y -f /etc/dropbear/dropbear_ed25519_host_key | awk '/^ssh-ed25519 / {print $2}' | run_probe 25 "$r/embedded/probe.cjs" "$main"
started=both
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
    run_probe 45 "$r/embedded/acceptance.mjs" &
    test_pid=$!
    # Sample CPU time against aggregate CPU ticks, including all cores.
    snapshots() {
        for i in 1 2 3 4 5; do
            awk '/^cpu / {sum=0; for(i=2;i<=9;i++)sum+=$i; printf "ticks %.0f\n", sum; exit}' /proc/stat
            awk 'FNR==1{target=0} /^Uid:/ {target=($2==791 || $2==792)}
                /^VmRSS:/ && target {
                    path=FILENAME; sub(/status$/, "stat", path)
                    if ((getline data < path)>0) {
                        split(data,a," "); print "process", a[1], a[14]+a[15], $2
                    }
                    close(path)
                }' /proc/[0-9]*/status 2>/dev/null || :
            kill -0 "$test_pid" 2>/dev/null || break
            sleep 1
        done
    }
    snapshots | awk '$1=="ticks"{t=$2}
        $1=="process"{
            if (last[$2] && t>last[$2])
                printf "PID %s CPU %.2f%% of total capacity, RSS %s KiB\n",$2,100*($3-used[$2])/(t-last[$2]),$4
            else print "PID", $2, "RSS", $4, "KiB"
            last[$2]=t; used[$2]=$3
        }'
    wait "$test_pid"
}
acceptance
echo "=== First acceptance passed ==="
pid_of() {
    ubus call service list "{\"name\":\"$1\"}" | awk '/"pid":/ {gsub(/[^0-9]/,"",$2);print $2;exit}'
}
for svc in mcp-viewer ssh-mcp; do
    port=2222
    [ "$svc" = mcp-viewer ] || port=3000
    old=$(pid_of "$svc")
    [ -n "$old" ] || { echo "Missing original PID for $svc"; exit 1; }
    echo "=== Restarting $svc PID $old ==="
    /etc/init.d/"$svc" restart || { echo "restart failed: $?"; exit 1; }
    i=0
    while :; do
        sleep 1
        i=$((i+1))
        new=$(pid_of "$svc")
        echo "$svc attempt $i PID $new"
        if [ -n "$old" ] && [ -n "$new" ] && [ "$new" != "$old" ] && check_listener "$port"; then
            if [ "$port" = 2222 ] || curl --noproxy "*" -fs --max-time 2 http://127.0.0.1:3000/health >/dev/null; then
                break
            fi
        fi
        [ "$i" -lt 30 ] || { echo "Timeout $svc"; exit 1; }
    done
done
echo "=== Post-restart acceptance ==="
check_listener 2222
check_listener 3000
acceptance
echo "=== Second acceptance passed ==="
sh "$r/embedded/rollback.sh"
trap - EXIT INT TERM HUP
after=$(baseline)
printf '%s\n' "$after"
[ "$before" = "$after" ] || { echo "Listener or watchdog baseline changed. Review required."; exit 1; }
echo "Local acceptance and stop verified. No tunnel started."
