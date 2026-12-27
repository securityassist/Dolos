# The simulator's container: the pta CLI plus exactly the allowlisted tools (see
# ALLOWED_BINARIES in src/pta/cage/actions.py). iproute2 is for `dolos init` only (reading this
# host's interfaces); the cage never runs it.
# Pinned by digest: a rebuild gets exactly this base image. Dependabot proposes updates.
# Two tools are built from source here because their published binaries carry known
# vulnerable code: ffuf 2.3.0 ships brotli 1.0.5 (an actively exploited critical flaw in
# decoding a server's response) and kerbrute 1.0.3 was built with Go 1.13 in 2019. Neither
# project has a release that fixes this. Every module comes through the Go module proxy and is
# verified against the public checksum database (sum.golang.org), so a tampered source fails
# the build. Only the two static binaries leave this stage.
FROM golang:1.27-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS gotools
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-trimpath
ARG FFUF_VERSION=2.3.0
ARG KERBRUTE_VERSION=1.0.3
RUN set -eu; \
    mkdir -p /src /out; \
    src() { cp -r "$(go mod download -json "$1" | sed -n 's/^\t"Dir": "\(.*\)",$/\1/p')" "$2"; chmod -R u+w "$2"; }; \
    src github.com/ffuf/ffuf/v2@v${FFUF_VERSION} /src/ffuf; \
    cd /src/ffuf; \
    go get github.com/andybalholm/brotli@v1.2.7 golang.org/x/net@v0.64.0; \
    go build -ldflags "-s -w -X github.com/ffuf/ffuf/v2/pkg/ffuf.VERSION=${FFUF_VERSION} -X github.com/ffuf/ffuf/v2/pkg/ffuf.VERSION_APPENDIX=" -o /out/ffuf .; \
    src github.com/ropnop/kerbrute@v${KERBRUTE_VERSION} /src/kerbrute; \
    cd /src/kerbrute; \
    go build -ldflags "-s -w -X github.com/ropnop/kerbrute/util.Version=v${KERBRUTE_VERSION}" -o /out/kerbrute .

FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14

# nmap, curl, smbclient (also provides rpcclient), ldap-utils (ldapsearch) and
# bind9-dnsutils (dig) are the apt-provided tools of the arsenal; iproute2 is for
# `dolos init` only. libcap2-bin provides setcap below; it stays, because iproute2 depends on
# it (removing it once took `ip` along, and with it `dolos init`'s view of this host).
#
# The container runs as an unprivileged user. nmap alone gets CAP_NET_RAW as a file
# capability, for the ping sweep and the UDP scan; NMAP_PRIVILEGED tells it to use it. No
# other program in the image has any capability.
RUN apt-get update \
 && apt-get install -y --no-install-recommends nmap curl smbclient ldap-utils bind9-dnsutils \
      iproute2 libcap2-bin \
 && setcap cap_net_raw+eip "$(readlink -f /usr/bin/nmap)" \
 && ip -V \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --home-dir /tmp --shell /usr/sbin/nologin dolos
ENV NMAP_PRIVILEGED=1 HOME=/tmp PYTHONDONTWRITEBYTECODE=1

# Pinned web tool, downloaded once at build time and verified by SHA-256. It is a single
# static binary; nothing phones home at run time (httpx is always invoked with -duc).
ARG HTTPX_VERSION=1.13.1
ARG HTTPX_SHA256=04c90929d8b20afec1ba859036beb86277cefa91e48adeff770137c9b37a9866
RUN set -eu; cd /tmp; \
    curl -fsSL -o httpx.zip "https://github.com/projectdiscovery/httpx/releases/download/v${HTTPX_VERSION}/httpx_${HTTPX_VERSION}_linux_amd64.zip"; \
    echo "${HTTPX_SHA256}  httpx.zip" | sha256sum -c -; \
    python3 -c "import zipfile; zipfile.ZipFile('httpx.zip').extract('httpx','/usr/local/bin')"; \
    chmod +x /usr/local/bin/httpx; \
    rm -f httpx.zip; \
    httpx -version

# ffuf (built above) and kerbrute: Kerberos username enumeration (AS-REQ per name, never a
# password).
COPY --from=gotools /out/ffuf /out/kerbrute /usr/local/bin/
RUN ffuf -V && kerbrute version

WORKDIR /app
# Python dependencies from the lockfile, each checked against its SHA-256; then Dolos itself,
# built with the locked setuptools, and pulling in nothing else.
COPY requirements.lock ./
RUN pip install --no-cache-dir --require-hashes -r requirements.lock
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir --no-deps --no-build-isolation .
COPY config ./config
COPY lab/facts.yaml lab/facts-hidden.yaml lab/facts-services.yaml lab/facts-realistic.yaml \
     lab/facts-firewall.yaml lab/facts-company.yaml ./lab/
COPY detections ./detections

USER 10001

# Idle until driven with `docker compose exec attacker pta ...`.
CMD ["sleep", "infinity"]
