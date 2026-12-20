# The router between the practice lab (10.66.2.0/24) and its second segment (10.66.3.0/24),
# for the network segment overview (profile segments). It forwards, answers a traceroute like
# any router, and filters a little, the way a segment firewall would.
FROM alpine:3.20
RUN apk add --no-cache iptables
COPY router.sh /router.sh
CMD ["/bin/sh", "/router.sh"]
