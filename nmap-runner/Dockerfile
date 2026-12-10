# Restricted Nmap runner (Doc 02, Section 9): TCP connect scans only, so no raw-socket capability is needed.
FROM python:3.12-alpine
RUN apk add --no-cache nmap nmap-scripts && adduser -D -u 10001 runner
COPY server.py /runner/server.py
USER 10001
ENTRYPOINT ["python3", "/runner/server.py"]
