# Egress gateway for engagement-scoped scans. Build from the repository root:
#   ./containers/egress-gateway/build.sh
FROM python:3.12-alpine

RUN apk add --no-cache nftables iproute2

COPY airaider/engagement/matching.py containers/egress-gateway/gateway.py /app/

LABEL org.opencontainers.image.title="AI-Raider egress gateway" \
      org.opencontainers.image.licenses="Apache-2.0"

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
ENTRYPOINT ["python", "/app/gateway.py"]
