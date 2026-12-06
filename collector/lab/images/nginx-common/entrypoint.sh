#!/bin/sh
# Lab web target. PID 1 is tini (docker --init). This prepares content and starts the REAL nginx
# from the distribution package (daemon mode, real log files), then idles so the lab driver
# controls every process with `docker exec`.
set -eu
distro=${WEB_DISTRO:?}

mkdir -p /var/www/lab/dir /var/www/lab/limited /var/www/lab/static
echo '<html><body>lab</body></html>' >/var/www/lab/index.html
echo 'ok' >/var/www/lab/limited/index.html
echo 'console.log(1)' >/var/www/lab/static/app.js
: >/var/www/lab/dir/.keep   # a directory with no index file: nginx answers 403 "directory index"
chmod -R a+rX /var/www/lab

# Basic auth fixture: ONE throwaway user whose password is random and never written anywhere else.
pw=$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')
printf 'labuser:%s\n' "$(openssl passwd -apr1 "$pw")" >/etc/nginx/lab.htpasswd
chmod 0644 /etc/nginx/lab.htpasswd

openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=lab.test" \
    -keyout /etc/nginx/lab-ssl.key -out /etc/nginx/lab-ssl.pem >/dev/null 2>&1
chmod 0600 /etc/nginx/lab-ssl.key

python3 /opt/lab-web/slow_upstream.py &

# The distribution's own nginx.conf, with only the documented lab accommodations applied:
# one worker (log order is then the order of completion) and error level "info" (so the
# collector's min-level policy has something to drop).
sed -i -E 's/^worker_processes .*/worker_processes 1;/' /etc/nginx/nginx.conf
sed -i -E 's|^error_log +/var/log/nginx/error.log.*|error_log /var/log/nginx/error.log info;|' /etc/nginx/nginx.conf
cp /opt/lab-web/lab.conf /etc/nginx/conf.d/lab.conf
nginx -t

# Log files as the distribution's own logrotate would create them (see /etc/logrotate.d/nginx):
# Ubuntu `www-data:adm 0640`; Rocky `nginx:root 0640`. Without this the lab would use root-owned
# 0644 files, which any user can read and which hide every permission problem.
case "$distro" in
    ubuntu) owner=www-data:adm ;;
    *) owner=nginx:root ;;
esac
for f in access error lab-combined lab-custom; do
    install -m 0640 -o "${owner%%:*}" -g "${owner##*:}" /dev/null "/var/log/nginx/$f.log"
done
# Rocky only: the documented operator step (ACL). A no-op on Ubuntu, which uses the adm group.
if [ "$distro" = rocky ]; then
    sh /opt/lab-web/grant-collector-read.sh soc-collector /var/log/nginx
fi

# The error log gets local time with no zone: run nginx in a real, non-UTC zone.
TZ=Europe/Berlin nginx
mkdir -p /var/lib/soc-collector /etc/soc-collector
chown soc-collector:soc-collector /var/lib/soc-collector
chmod 700 /var/lib/soc-collector
chown root:soc-collector /etc/soc-collector
chmod 750 /etc/soc-collector
exec sleep infinity
