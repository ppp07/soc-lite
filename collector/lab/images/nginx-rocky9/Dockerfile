# Disposable lab image: Rocky Linux 9 with the distribution's own nginx package. Lab-only.
FROM rockylinux:9
ENV PYTHONDONTWRITEBYTECODE=1
RUN dnf -y install --setopt=install_weak_deps=False nginx openssl python3.12 tzdata iproute \
      procps-ng acl logrotate findutils passwd shadow-utils util-linux \
 && dnf clean all && rm -rf /var/cache/dnf
COPY images/nginx-common/ /opt/lab-web/
RUN chmod +x /opt/lab-web/entrypoint.sh \
 && ln -sf /usr/bin/python3.12 /usr/local/bin/python3 \
 && useradd --system --uid 2000 --create-home --shell /bin/sh soc-collector \
 && groupadd --system soclog && usermod -aG soclog soc-collector
ENV WEB_DISTRO=rocky
ENTRYPOINT ["/opt/lab-web/entrypoint.sh"]
