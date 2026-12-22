# Codebrief: python + git + gitleaks + osv-scanner + semgrep (all versions pinned; binaries checksum-verified).
# linux/amd64 only (the pinned binaries are amd64).
FROM python:3.13-slim-trixie
RUN apt-get update && apt-get -y upgrade && apt-get install -y --no-install-recommends ca-certificates curl git tzdata \
 && rm -rf /var/lib/apt/lists/*
ARG GITLEAKS_VERSION=8.30.1
ARG GITLEAKS_SHA256=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
RUN curl -fsSL -o /tmp/gl.tgz "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" \
 && echo "${GITLEAKS_SHA256}  /tmp/gl.tgz" | sha256sum -c - \
 && tar -xzf /tmp/gl.tgz -C /usr/local/bin gitleaks && rm /tmp/gl.tgz
ARG OSV_VERSION=2.7.1
ARG OSV_SHA256=fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8
RUN curl -fsSL -o /usr/local/bin/osv-scanner "https://github.com/google/osv-scanner/releases/download/v${OSV_VERSION}/osv-scanner_linux_amd64" \
 && echo "${OSV_SHA256}  /usr/local/bin/osv-scanner" | sha256sum -c - && chmod 755 /usr/local/bin/osv-scanner
ARG SEMGREP_VERSION=1.188.0
RUN pip install --no-cache-dir "semgrep==${SEMGREP_VERSION}"
# A normal user (uid 1000): the scanners read hostile files and never need root. /data must be writable for this uid.
RUN useradd -u 1000 -m -d /home/codebrief codebrief && mkdir -p /data && chown codebrief /data
COPY codebrief.py entrypoint.sh /app/
COPY rules /app/rules
RUN chmod 755 /app/entrypoint.sh /app/codebrief.py
USER codebrief
# No usage reports and no update check: semgrep only runs the local rules.
ENV SEMGREP_SEND_METRICS=off SEMGREP_ENABLE_VERSION_CHECK=0 PYTHONUNBUFFERED=1
# Healthy = it can write its data folder, which every scan needs (a wrong owner is the usual mistake). The daily loop is
# the main process: if it ends, the container stops and Docker restarts it.
HEALTHCHECK --interval=5m --timeout=10s --start-period=10s CMD test -w /data || exit 1
ENTRYPOINT ["/app/entrypoint.sh"]
