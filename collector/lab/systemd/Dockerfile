# Throwaway Ubuntu 24.04 with a real systemd, rsyslog and sudo, for validating the collector's documented
# installation and unit file (Day 29). Not a deployment image. See validate.sh.
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends systemd systemd-sysv rsyslog sudo python3 python3-venv \
      curl ca-certificates acl iproute2 procps \
 && apt-get clean && rm -rf /var/lib/apt/lists/* \
 && systemctl mask getty.target console-getty.service systemd-logind.service systemd-networkd.service \
      systemd-resolved.service systemd-timesyncd.service apt-daily.timer apt-daily-upgrade.timer
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
