#!/bin/sh
# The operator step that lets the unprivileged collector user read nginx's logs on Rocky Linux 9.
# Ubuntu needs nothing: its logs are group `adm` (0640) and the collector user is in `adm`.
#
# Rocky: /var/log/nginx is root:root 0711 and logrotate re-creates logs as `nginx:root 0640`, which
# no other user can read. A POSIX ACL on the directory (read+list, so rotated siblings can be
# found) and a DEFAULT ACL (so every file nginx or logrotate creates later is readable too) fixes
# that without changing the owner, group or mode that the package and logrotate set.
set -eu
user=${1:-soc-collector}
dir=${2:-/var/log/nginx}
setfacl -m "u:$user:rx" "$dir"
setfacl -d -m "u:$user:r" "$dir"
for f in "$dir"/*.log "$dir"/*.log.[0-9]*; do
    [ -f "$f" ] && setfacl -m "u:$user:r" "$f"
done
exit 0
