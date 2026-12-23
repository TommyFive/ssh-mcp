#!/bin/sh
# Check the actual acceptance launcher on ash without invoking host services.
set -eu
umask 077
fragment=$(mktemp)
sed -n '/^work=$(mktemp -d /,/^run_probe 15 --version$/p' deploy/embedded/check.sh > "$fragment"
timeout() {
    [ "$1" = 15 ] && [ "$2" = ujail ] && [ "$3" = -C ] || return 1
    node -e '
        const assert = require("node:assert/strict");
        const policy = require(process.argv[1]);
        assert.deepEqual(policy, { bounding: [], effective: [], permitted: [], inheritable: [], ambient: [] });
    ' "$4" || return 1
    shift 4
    [ "$1 $2 $3 $4 $5 $6 $7 $8 $9" = "-c -U sshmcp -G sshmcp -E -i -- /bin/ash" ] || return 1
    [ "${10}" = -c ] && [ "${12}" = probe ] && [ "${13}" = --version ] || return 1
    sh -n -c "${11}" || return 1
    return "$probe_result"
}
probe_result=19
result=0
( . "$fragment" ) || result=$?
[ "$result" = 19 ]
probe_result=0
( . "$fragment" )
echo 'Probe configuration and failure propagation verified'

# Verify fallback process selection with and without short-lived children.
proc=$(mktemp -d)
sed -n '/^watch_identity() {/,/^}/p' deploy/embedded/check.sh > "$proc/functions"
. "$proc/functions"
fixture() {
    mkdir -p "$proc/$1"
    echo wan-watchdog > "$proc/$1/comm"
    echo "$1 (wan-watchdog) $2 $3 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 $4 0" > "$proc/$1/stat"
}
fixture 20 S 1 501
fixture 21 R 20 502
fixture 22 S 21 503
leader=$(watch_identity wan-watchdog "" "$proc")
[ "$leader" = "wan-watchdog pid=20 start=501" ]
mv "$proc/21" "$proc/finished"
[ "$leader" = "$(watch_identity wan-watchdog "" "$proc")" ]
fixture 20 S 1 900
[ "$leader" != "$(watch_identity wan-watchdog "" "$proc")" ]
fixture 23 S 1 901
if watch_identity wan-watchdog "" "$proc" 2>/dev/null; then exit 1; fi
[ "$leader" != "$(watch_identity wan-watchdog 20 "$proc")" ]
fixture 20 Z 1 900
if watch_identity wan-watchdog 20 "$proc" 2>/dev/null; then exit 1; fi
echo 'Watchdog leader selection, helper churn, ambiguity and PID reuse verified'

# Simulate a delayed health endpoint and a service that never replaces its PID.
sed -n '/^for svc in mcp-viewer ssh-mcp; do$/,/^done$/p' deploy/embedded/check.sh |
    sed 's@^    /etc/init.d/"$svc" restart@    mock_restart "$svc"@' > "$proc/restart"
grep -q 'mock_restart' "$proc/restart"
if grep -q /etc/init.d "$proc/restart"; then exit 1; fi
mock_restart() { restarted=$1; }
pid_of() {
    if [ "$restarted" = "$1" ] && [ "$change" = yes ]; then echo 31; else echo 30; fi
}
sleep() { :; }
check_listener() { return 0; }
curl() { [ "$i" -ge 3 ]; }
restarted=
change=yes
( . "$proc/restart"; [ "$i" = 3 ] )
change=no
if ( . "$proc/restart" ) >/dev/null; then exit 1; fi
echo 'Delayed readiness and missing PID replacement verified'
fixture 40 S 1 1000
sed -i 's/wan-watchdog/gre-backhaul-wa/g' "$proc/40/comm" "$proc/40/stat"
[ "$(watch_identity gre-backhaul-watchdog 40 "$proc")" = "gre-backhaul-watchdog pid=40 start=1000" ]
