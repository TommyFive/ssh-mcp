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
