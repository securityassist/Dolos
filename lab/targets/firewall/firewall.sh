#!/bin/sh
# The firewall between the office (10.66.2.0/24) and the management segment (10.66.3.16/28).
# It drops everything without an answer, ping included, except two forgotten rules. The
# segment's hosts see the firewall as the sender (masquerade), so they need no route back.
set -eu
iptables -P FORWARD DROP
iptables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A FORWARD -d 10.66.3.20 -p tcp --dport 18085 -j ACCEPT
iptables -A FORWARD -d 10.66.3.21 -p tcp --dport 28085 -j ACCEPT
iptables -t nat -A POSTROUTING -d 10.66.3.16/28 -j MASQUERADE
exec sleep infinity
