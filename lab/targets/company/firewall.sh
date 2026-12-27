#!/bin/sh
# The firewall between the office (10.66.2.0/24) and the server segment (10.66.3.32/28). It drops
# everything without an answer, ping included, except one port on each of six hosts. The
# segment's hosts see the firewall as the sender (masquerade), so they need no route back.
set -eu
iptables -P FORWARD DROP
iptables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A FORWARD -d 10.66.3.36 -p tcp --dport 18443 -j ACCEPT
iptables -A FORWARD -d 10.66.3.37 -p tcp --dport 8081 -j ACCEPT
iptables -A FORWARD -d 10.66.3.38 -p tcp --dport 8443 -j ACCEPT
iptables -A FORWARD -d 10.66.3.39 -p tcp --dport 28443 -j ACCEPT
iptables -A FORWARD -d 10.66.3.40 -p tcp --dport 8080 -j ACCEPT
iptables -A FORWARD -d 10.66.3.42 -p tcp --dport 8888 -j ACCEPT
iptables -t nat -A POSTROUTING -d 10.66.3.32/28 -j MASQUERADE
exec sleep infinity
