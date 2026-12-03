FROM python:3.12-alpine
# wg — читать внешние адреса пиров (нужны network_mode: host и NET_ADMIN)
RUN apk add --no-cache wireguard-tools-wg tzdata \
 && pip install --no-cache-dir maxminddb==2.* requests==2.*
COPY vpngeo.py /app/vpngeo.py
WORKDIR /app
HEALTHCHECK --interval=60s --timeout=5s --start-period=120s \
  CMD python3 -c "import os,sys,time; sys.exit(0 if time.time()-os.path.getmtime('/data/heartbeat') < 600 else 1)"
CMD ["python3", "-u", "/app/vpngeo.py"]
