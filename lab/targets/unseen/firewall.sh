#!/bin/sh
# The firewall between the office (10.66.2.160/27) and the back-end segment (10.66.3.64/28). It
# drops everything without an answer, ping included, except one port on each of six hosts. The
# segment's hosts see the firewall as the sender (masquerade), so they need no route back.
set -eu
iptables -P FORWARD DROP
iptables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A FORWARD -d 10.66.3.66 -p tcp --dport 2121 -j ACCEPT
iptables -A FORWARD -d 10.66.3.67 -p tcp --dport 873 -j ACCEPT
iptables -A FORWARD -d 10.66.3.68 -p tcp --dport 2049 -j ACCEPT
iptables -A FORWARD -d 10.66.3.69 -p tcp --dport 8000 -j ACCEPT
iptables -A FORWARD -d 10.66.3.70 -p tcp --dport 3000 -j ACCEPT
iptables -A FORWARD -d 10.66.3.71 -p tcp --dport 2375 -j ACCEPT
iptables -t nat -A POSTROUTING -d 10.66.3.64/28 -j MASQUERADE
exec sleep infinity
