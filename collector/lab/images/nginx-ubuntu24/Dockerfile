# Disposable lab image: Ubuntu 24.04 with the distribution's own nginx package. Lab-only.
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive PYTHONDONTWRITEBYTECODE=1
RUN apt-get update \
 && apt-get install -y --no-install-recommends nginx openssl python3 tzdata iproute2 procps \
      logrotate acl ca-certificates passwd util-linux \
 && rm -rf /var/lib/apt/lists/*
COPY images/nginx-common/ /opt/lab-web/
RUN chmod +x /opt/lab-web/entrypoint.sh \
 && useradd --system --uid 2000 --create-home --shell /bin/sh soc-collector \
 && usermod -aG adm soc-collector
ENV WEB_DISTRO=ubuntu
ENTRYPOINT ["/opt/lab-web/entrypoint.sh"]
