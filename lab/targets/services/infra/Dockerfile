# Services scenario: infrastructure server. BIND, authoritative for branch.lab and allowing
# zone transfers to anyone (a classic misconfiguration), and an SNMP agent that answers the
# default community "public" read-only.
FROM alpine:3.20
RUN apk add --no-cache bind net-snmp \
 && mkdir -p /var/bind /run/named && chown named:named /run/named
COPY named.conf /etc/bind/named.conf
COPY branch.lab.zone /var/bind/branch.lab.zone
COPY snmpd.conf /etc/snmp/snmpd.conf
EXPOSE 53 53/udp 161/udp
CMD ["/bin/sh", "-c", "named -u named -c /etc/bind/named.conf && exec snmpd -f -Lo -C -c /etc/snmp/snmpd.conf"]
