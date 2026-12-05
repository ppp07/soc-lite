#!/bin/sh
# Lab container entrypoint. PID 1 is tini (docker --init); this script prepares the role and
# then idles, so the lab driver controls every process with `docker exec` (start, signal, kill).
set -eu
role=${LAB_ROLE:-idle}

wait_for_socket() {
    i=0
    while [ ! -S /dev/log ] && [ "$i" -lt 50 ]; do
        sleep 0.1
        i=$((i + 1))
    done
}

case "$role" in
target)
    # Lab accommodation: some container base images ship /run/nologin, which makes pam_nologin
    # refuse every non-root login. A real host does not have it.
    rm -f /run/nologin /etc/nologin
    mkdir -p /run/sshd /run/soc-collector /var/lib/soc-collector /etc/soc-collector
    ssh-keygen -A >/dev/null 2>&1
    /opt/lab-image/start-syslog.sh
    wait_for_socket
    chown soc-collector:soc-collector /var/lib/soc-collector /run/soc-collector
    chmod 700 /var/lib/soc-collector
    chown root:soc-collector /etc/soc-collector
    chmod 750 /etc/soc-collector
    /usr/sbin/sshd
    ;;
tls)
    mkdir -p /etc/lab-tls
    cd /etc/lab-tls
    openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=soccollab-lab-ca" \
        -keyout ca.key -out ca.pem >/dev/null 2>&1
    openssl req -newkey rsa:2048 -nodes -subj "/CN=soccollab-tls" -keyout server.key \
        -out server.csr >/dev/null 2>&1
    printf 'subjectAltName=DNS:soccollab-tls\n' >ext.cnf
    openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 \
        -extfile ext.cnf -out server.pem >/dev/null 2>&1
    cat server.pem >server-chain.pem
    chmod 600 ca.key server.key
    # 8444: a certificate that expired in 2020; 8445: a valid certificate for a different name.
    mkdir -p ca-db
    : >ca-db/index.txt
    echo 01 >ca-db/serial
    cat >ca.cnf <<'CNF'
[ca]
default_ca = CA_default
[CA_default]
dir = /etc/lab-tls
database = $dir/ca-db/index.txt
new_certs_dir = $dir/ca-db
serial = $dir/ca-db/serial
default_md = sha256
policy = policy_any
unique_subject = no
[policy_any]
commonName = supplied
[ext]
subjectAltName = DNS:soccollab-tls
CNF
    openssl req -newkey rsa:2048 -nodes -subj "/CN=soccollab-tls" -keyout expired.key \
        -out expired.csr >/dev/null 2>&1
    openssl ca -batch -config ca.cnf -cert ca.pem -keyfile ca.key -in expired.csr \
        -out expired.pem -startdate 20200101000000Z -enddate 20200102000000Z \
        -extensions ext >/dev/null 2>&1
    openssl req -newkey rsa:2048 -nodes -subj "/CN=other.example" -keyout wrongname.key \
        -out wrongname.csr >/dev/null 2>&1
    printf 'subjectAltName=DNS:other.example\n' >wrongname.cnf
    openssl x509 -req -in wrongname.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 \
        -extfile wrongname.cnf -out wrongname.pem >/dev/null 2>&1
    chmod 600 expired.key wrongname.key
    for spec in 8443:server-chain.pem:server.key 8444:expired.pem:expired.key \
        8445:wrongname.pem:wrongname.key; do
        port=${spec%%:*}
        rest=${spec#*:}
        socat "OPENSSL-LISTEN:$port,fork,reuseaddr,cert=/etc/lab-tls/${rest%%:*},key=/etc/lab-tls/${rest#*:},verify=0" \
            "TCP:soccollab-backend:8000" &
    done
    ;;
*) ;;
esac
exec sleep infinity
