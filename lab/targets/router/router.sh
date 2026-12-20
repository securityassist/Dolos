#!/bin/sh
# Filter towards the segment: ping is dropped, and so are SSH and RDP (a scan sees them as
# filtered: no answer at all). Everything else is forwarded. The segment's hosts see the
# router as the sender (masquerade), so they need no route back to the lab.
set -eu
iptables -A FORWARD -d 10.66.3.0/24 -p icmp --icmp-type echo-request -j DROP
iptables -A FORWARD -d 10.66.3.0/24 -p tcp -m multiport --dports 22,3389 -j DROP
iptables -t nat -A POSTROUTING -d 10.66.3.0/24 -j MASQUERADE
exec sleep infinity
