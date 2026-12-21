# Dolos's own sensor, unprivileged: Zeek as the owner of deploy/ instead of root. The two
# capabilities packet capture needs go on the zeek binary itself; compose still drops every
# other one. Built locally from the pinned upstream image (./dolos up does this).
FROM zeek/zeek:9.0.2@sha256:3e411089767bdcb3c5e6c07c1326d8bbad95a7a5515c7fc345ca48373ca66366

# setcap comes from libcap2-bin, removed again in the same layer.
RUN apt-get update \
 && apt-get install -y --no-install-recommends libcap2-bin \
 && setcap cap_net_raw,cap_net_admin+eip /usr/local/zeek/bin/zeek \
 && getcap /usr/local/zeek/bin/zeek | grep -q cap_net_admin \
 && apt-get purge -y libcap2-bin \
 && rm -rf /var/lib/apt/lists/*

USER 10001
