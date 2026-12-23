#!/bin/ash
[ "$(id -u)" = 792 ] || exit 126
case "${SSH_ORIGINAL_COMMAND-}" in
    uptime) exec /bin/busybox uptime ;;
    id) exec /bin/busybox id ;;
    'uname -s') exec /bin/busybox uname -s ;;
    *) exit 126 ;;
esac
