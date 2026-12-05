# Disposable lab image: Rocky Linux 8 (RHEL 8 family, OpenSSH 8.0) with real sshd, sudo, su, PAM, rsyslog.
FROM rockylinux:8
LABEL com.soc-lite.lab=collector-day12
ENV PYTHONDONTWRITEBYTECODE=1
RUN dnf -y install --setopt=install_weak_deps=False openssh-server openssh-clients rsyslog sudo \
      logrotate acl python3.12 openssl procps-ng iproute passwd util-linux findutils \
 && dnf clean all && rm -rf /var/cache/dnf
COPY images/common/ /opt/lab/
COPY images/rocky8/ /opt/lab-image/
RUN chmod +x /opt/lab/entrypoint.sh /opt/lab-image/start-syslog.sh \
 && cp /opt/lab-image/sshd-lab.conf /etc/ssh/sshd_config.d/10-lab.conf \
 && sed -i 's/^session\s\+required\s\+pam_loginuid.so/session optional pam_loginuid.so/' /etc/pam.d/sshd /etc/pam.d/su /etc/pam.d/su-l /etc/pam.d/sudo 2>/dev/null || true \
 && ln -sf /usr/bin/python3.12 /usr/local/bin/python3 \
 && (test ! -e /usr/bin/systemctl || mv /usr/bin/systemctl /usr/bin/systemctl.real) \
 && install -m 0755 /opt/lab-image/systemctl-shim /usr/bin/systemctl \
 && useradd --system --uid 2000 --create-home --shell /bin/sh soc-collector \
 && groupadd --system soclog
ENTRYPOINT ["/opt/lab/entrypoint.sh"]
