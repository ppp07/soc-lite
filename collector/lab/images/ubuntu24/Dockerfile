# Disposable lab image: Ubuntu 24.04 with real sshd, sudo, su, PAM and rsyslog (auth.log).
# Also used for the attacker and TLS-proxy roles. Built only by the collector lab.
FROM ubuntu:24.04
LABEL com.soc-lite.lab=collector-day12
ENV DEBIAN_FRONTEND=noninteractive PYTHONDONTWRITEBYTECODE=1
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssh-server openssh-client rsyslog sudo \
      logrotate acl python3 socat openssl procps iproute2 ca-certificates passwd util-linux \
 && rm -rf /var/lib/apt/lists/*
COPY images/common/ /opt/lab/
COPY images/ubuntu24/ /opt/lab-image/
RUN chmod +x /opt/lab/entrypoint.sh /opt/lab-image/start-syslog.sh \
 # the lab accommodations, each one a deliberate deviation from a stock host:
 && cp /opt/lab-image/sshd-lab.conf /etc/ssh/sshd_config.d/10-lab.conf \
 && sed -i 's/^session\s\+required\s\+pam_loginuid.so/session optional pam_loginuid.so/' /etc/pam.d/sshd /etc/pam.d/su /etc/pam.d/su-l /etc/pam.d/sudo 2>/dev/null || true \
 && sed -i 's/^module(load="imklog".*$/# imklog disabled: no kernel log in a container/' /etc/rsyslog.conf \
 && useradd --system --uid 2000 --create-home --shell /bin/sh soc-collector \
 && usermod -aG adm soc-collector
ENTRYPOINT ["/opt/lab/entrypoint.sh"]
