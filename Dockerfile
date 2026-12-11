# AegisMimic — container image.
# NOTE: a container only sees its own PID namespace by default, so this
# protects the container, NOT the host. For host protection use
# docker-compose.host.yml (pid: host) or the native systemd install.
FROM python:3.12-slim

WORKDIR /opt/aegismimic
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY aegismimic.py ./
COPY core ./core
COPY audit ./audit
COPY config ./config

RUN mkdir -p /secure/backup /var/log/aegismimic/snapshots
VOLUME ["/secure/backup", "/var/log/aegismimic"]

ENTRYPOINT ["python3", "aegismimic.py"]
CMD ["--watch", "/secure/backup", "--config", "config/policy.yaml", \
     "--log-file", "/var/log/aegismimic/audit.log", \
     "--snapshot-dir", "/var/log/aegismimic/snapshots"]
