# Egress gateway for engagement-scoped scans. Build from the repository root:
#   ./containers/egress-gateway/build.sh
# The digest is the index for all platforms: the tag in the registry can move.
FROM python:3.12-alpine@sha256:3ed2b2d6f92e4b4fce1ae0ea0e6759f05799626387ec288962e947565ab7d3dc

RUN apk add --no-cache nftables iproute2

COPY airaider/engagement/matching.py containers/egress-gateway/gateway.py /app/

LABEL org.opencontainers.image.title="AI-Raider egress gateway" \
      org.opencontainers.image.licenses="Apache-2.0"

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
ENTRYPOINT ["python", "/app/gateway.py"]
