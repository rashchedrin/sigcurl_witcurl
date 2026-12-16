# A sigcurl/witcurl record-and-witness node. Build from the repo root:
#   docker build -f deploy/Dockerfile -t sigcurl-node .
# The node needs no Bend2, Bun or bubblewrap: it logs, mirrors and
# witnesses; it never runs scripts.
FROM node:24-bookworm-slim AS build
WORKDIR /src
COPY . .
RUN node tools/build.mjs /out

# Node 24.7+: ML-DSA signatures (OpenSSL 3.5)
FROM node:24-bookworm-slim
# witnesses fetch with curl, so a site sees an ordinary curl request
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=build /out /opt/sigcurl
COPY deploy/entrypoint.sh /entrypoint.sh
RUN chmod 755 /entrypoint.sh && mkdir -p /data
VOLUME /data
EXPOSE 8443
ENTRYPOINT ["/entrypoint.sh"]
