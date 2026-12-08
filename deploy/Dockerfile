# A sigcurl/witcurl record-and-witness node. Build from the repo root:
#   docker build -f deploy/Dockerfile -t sigcurl-node .
# The node needs no Bend2, Bun or bubblewrap: it logs, mirrors and
# witnesses; it never runs scripts.
FROM node:24-bookworm-slim AS build
WORKDIR /src
COPY . .
RUN node tools/build.mjs /out

FROM node:22-bookworm-slim
COPY --from=build /out /opt/sigcurl
COPY deploy/entrypoint.sh /entrypoint.sh
RUN chmod 755 /entrypoint.sh && mkdir -p /data
VOLUME /data
EXPOSE 8080
ENTRYPOINT ["/entrypoint.sh"]
