# The HA add-on wraps the published GHCR image and translates the
# add-on's options.json into the env vars netwatch expects.

ARG BUILD_FROM=ghcr.io/dodgerbluee/netwatch:latest
FROM ${BUILD_FROM}

USER root

# bashio is available in HA add-on base images, but the published netwatch
# image is a plain python:slim — we need to install jq for option parsing.
RUN apt-get update \
    && apt-get install -y --no-install-recommends jq curl \
    && rm -rf /var/lib/apt/lists/*

COPY run.sh /run.sh
RUN chmod +x /run.sh

# run.sh ends in the image's own entrypoint, which drops root.
# The same folder run.sh uses, so commands run with `docker exec` find the database.
ENV NETWATCH_DATA_DIR=/share/netwatch

ENTRYPOINT ["/run.sh"]
