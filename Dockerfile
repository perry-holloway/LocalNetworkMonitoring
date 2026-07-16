FROM python:3.12-alpine
WORKDIR /app
ARG BUILD_REV=local
ENV BUILD_REV=${BUILD_REV}
COPY unifi_monitor ./unifi_monitor
RUN addgroup -S monitor && adduser -S monitor -G monitor && mkdir /data && chown monitor:monitor /data
USER monitor
ENV DB_PATH=/data/unifi-monitor.db \
    DASHBOARD_HOST=0.0.0.0 \
    DASHBOARD_PORT=8080 \
    PYTHONUNBUFFERED=1
EXPOSE 5514/udp
EXPOSE 8080/tcp
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD wget -qO- http://127.0.0.1:8080/api/summary >/dev/null || exit 1
CMD ["python", "-m", "unifi_monitor"]
