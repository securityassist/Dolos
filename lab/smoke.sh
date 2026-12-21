#!/usr/bin/env bash
# Smoke test for the practice lab: run each action once through the cage, then check that
# every sensor (Zeek, the three target hosts and the domain controller) recorded it. Run after `make lab-up`.
set -euo pipefail

cd "$(dirname "$0")"
OUT=../out/lab
dc() { docker compose -f docker-compose.yml "$@"; }
pta() { dc exec -T attacker pta exec config/lab.yaml "$@"; }

echo "== running one of each action through the cage"
pta ping_sweep      '{"network": "10.66.2.8/29"}'                                > /dev/null
pta port_scan       '{"target": "10.66.2.10", "top_ports": 20}'                  > /dev/null
pta service_detect  '{"target": "10.66.2.10", "ports": [80]}'                    > /dev/null
pta nse_safe        '{"target": "10.66.2.11", "ports": [22], "scripts": ["ssh-hostkey", "banner"]}' > /dev/null
pta http_probe      '{"target": "10.66.2.10", "paths": ["/", "/robots.txt", "/admin", "/.env"]}' > /dev/null
pta web_fingerprint '{"target": "10.66.2.10", "port": 80}'                        > /dev/null
pta web_content_scan '{"target": "10.66.2.10", "port": 80}'                       > /dev/null
pta smb_list_shares '{"target": "10.66.2.12"}'                                   > /dev/null
# The domain controller: RootDSE, DNS SRV records, a passwordless SMB logon.
pta nse_safe        '{"target": "10.66.2.13", "ports": [389], "scripts": ["ldap-rootdse"]}' > /dev/null
pta dns_srv_lookup  '{"target": "10.66.2.13", "domain": "dolos.lab"}'           > /dev/null
pta smb_list_shares '{"target": "10.66.2.13"}'                                   > /dev/null
pta smb_enum        '{"target": "10.66.2.13"}'                                   > /dev/null
pta ldap_query      '{"target": "10.66.2.13", "query": "users", "domain": "dolos.lab"}' > /dev/null
pta kerbrute_userenum '{"target": "10.66.2.13", "domain": "dolos.lab"}'          > /dev/null
# The actions added in 1.1, against the domain controller and the web host.
pta cldap_ping      '{"target": "10.66.2.13"}'                                   > /dev/null
pta rpc_endpoint_enum '{"target": "10.66.2.13"}'                                 > /dev/null
pta password_policy_discovery '{"target": "10.66.2.13", "domain": "dolos.lab"}'  > /dev/null
pta domain_trust_enum '{"target": "10.66.2.13", "domain": "dolos.lab"}'          > /dev/null
pta reverse_dns_sweep '{"network": "10.66.2.8/29", "dns_server": "10.66.2.13"}'  > /dev/null
pta tls_cert_inspect '{"target": "10.66.2.13", "ports": [636]}'                  > /dev/null
pta adcs_endpoint_discovery '{"target": "10.66.2.10"}'                           > /dev/null
pta ping_sweep      '{"network": "10.66.2.8/29", "probes": "arp"}'               > /dev/null
# Passive: sends nothing, reads back what the lab sensor heard. The DC registers its NetBIOS
# names only when it starts, so names show only if the sensor ran then; the summary always.
pta passive_discovery '{"network": "10.66.2.8/29"}' | grep -q '"heard"' \
  || { echo "FAIL: passive_discovery did not read the sensor log"; exit 1; }

echo "== the cage must still refuse out-of-scope targets"
# 10.66.3.10: another network. 10.66.2.1: the Docker gateway, which is the host itself.
for target in 10.66.3.10 10.66.2.1; do
  if pta port_scan "{\"target\": \"$target\"}" > /dev/null; then
    echo "FAIL: out-of-scope target $target was allowed"; exit 1
  fi
done
# A PTR sweep may only ask a DNS server inside the scope.
if pta reverse_dns_sweep '{"network": "10.66.2.8/29", "dns_server": "10.66.2.1"}' > /dev/null; then
  echo "FAIL: reverse_dns_sweep asked an out-of-scope DNS server"; exit 1
fi

fail=0
# expect <description> <file> <needle> [re]; waits up to 40s for the sensor to flush.
# The needle is a fixed string, or a basic regex when the fourth argument is "re".
expect() {
  local what=$1 file=$2 needle=$3 mode=-F
  [ "${4:-}" = re ] && mode=-G
  for _ in $(seq 40); do
    if grep -q "$mode" -- "$needle" "$file" 2>/dev/null; then echo "  ok    $what"; return; fi
    sleep 1
  done
  echo "  FAIL  $what  (no '$needle' in $file)"; fail=1
}

echo "== checking the sensors"
expect "zeek conn.log: ping sweep (ICMP echo to smb)" "$OUT/zeek/conn.log" '"id.orig_p":8,"id.resp_h":"10.66.2.12","id.resp_p":0,"proto":"icmp"'
expect "zeek conn.log: port scan on web host"        "$OUT/zeek/conn.log"  '"id.resp_h":"10.66.2.10"'
expect "zeek http.log: probe for /robots.txt"        "$OUT/zeek/http.log"  '"uri":"/robots.txt"'
expect "nginx log: ffuf web content scan"            "$OUT/web/access.json" 'Fuzz Faster U Fool'
expect "zeek ssh.log: ssh fingerprinting"            "$OUT/zeek/ssh.log"   '"id.resp_h":"10.66.2.11"'
expect "nginx access log: /.env probe, 404"          "$OUT/web/access.json" '"uri":"/.env","protocol":"HTTP/1.1","status":404'
expect "sshd log: connection from the attacker"      "$OUT/ssh/auth.log"   'sshd\[[0-9]*\]: Connection from 10.66.2.100' re
expect "samba log: passwordless logon"                 "$OUT/smb/smbd.log"   '10.66.2.100'
expect "zeek dns.log: DC locator SRV lookup"         "$OUT/zeek/dns.log"   '"query":"_ldap._tcp.dolos.lab"'
expect "zeek kerberos.log: kerbrute AS-REQ sweep"    "$OUT/zeek/kerberos.log" '"request_type":"AS"'
expect "zeek ldap_search.log: RootDSE read on the DC"  "$OUT/zeek/ldap_search.log" '"id.resp_h":"10.66.2.13"'
expect "DC samba log: logon from the attacker"         "$OUT/dc/samba.log"   '"remoteAddress": "ipv4:10.66.2.100'
expect "audit log: denied out-of-scope proposal"     "../out/audit.jsonl"  'outside scope'
expect "zeek dce_rpc.log: SAMR password policy read"  "$OUT/zeek/dce_rpc.log" '"operation":"SamrGetDomainPasswordInformation"'
expect "zeek dce_rpc.log: Netlogon trust listing"     "$OUT/zeek/dce_rpc.log" '"operation":"DsrEnumerateDomainTrusts"'
expect "zeek dce_rpc.log: endpoint mapper lookups"    "$OUT/zeek/dce_rpc.log" '"operation":"ept_lookup"'
expect "zeek dns.log: PTR sweep at the DC"            "$OUT/zeek/dns.log"   '"query":"9.2.66.10.in-addr.arpa"'
expect "zeek http.log: /certsrv/ probe"               "$OUT/zeek/http.log"  '"uri":"/certsrv/"'
expect "zeek conn.log: CLDAP ping (UDP 389)"          "$OUT/zeek/conn.log"  '"id.resp_p":389,"proto":"udp"'

# Detections are tested against these logs, so nothing but the simulator may appear in them.
for f in "$OUT/web/access.json" "$OUT/ssh/auth.log"; do
  if grep -qF '127.0.0.1' "$f"; then echo "  FAIL  $f contains local (healthcheck?) traffic"; fail=1
  else echo "  ok    no local noise in $(basename "$f")"; fi
done

dc exec -T attacker pta verify-audit out/audit.jsonl

echo "== the attacker must not be able to reach Kusto (by name, via the host, or locally)"
for url in http://kusto:8080 http://10.66.2.1:8080 http://127.0.0.1:8080; do
  if dc exec -T attacker curl -s -m 3 -o /dev/null "$url"; then
    echo "  FAIL  attacker reached $url"; fail=1
  else echo "  ok    $url unreachable"; fi
done

echo "== telemetry pipeline: normalize to ASIM, load into Kusto, query with KQL"
sleep 12   # let Zeek expire the last half-open scan connections into conn.log
dc run --rm -T pipeline pta load-kusto
# kql_expect <description> <KQL ending in `| count`>: passes when the count is above zero.
kql_expect() {
  local what=$1 out
  out=$(dc run --rm -T pipeline pta kql "$2" 2>&1) || true
  if echo "$out" | grep -qE '"Count": [1-9]'; then echo "  ok    $what"
  else echo "  FAIL  $what  ($out)"; fail=1; fi
}
kql_expect "Zeek: rejected connections from the port scan" \
  "ASimNetworkSessionLogs | where EventProduct == 'Zeek' and EventResultDetails == 'Reset' | count"
kql_expect "Zeek: ICMP echo from the ping sweep" \
  "ASimNetworkSessionLogs | where NetworkProtocol == 'ICMP' and NetworkIcmpType == '8' | count"
kql_expect "sshd: failed SSH handshakes (fingerprinting)" \
  "ASimNetworkSessionLogs | where EventProduct == 'OpenSSH' and EventResult == 'Failure' | count"
kql_expect "nginx: /.env probe answered 404" \
  "ASimWebSessionLogs | where EventProduct == 'Nginx' and UrlOriginal == '/.env' and EventResultDetails == '404' | count"
kql_expect "Zeek http: requests seen on the wire" \
  "ASimWebSessionLogs | where EventProduct == 'Zeek' | count"
kql_expect "Zeek dns: SRV lookups at the domain controller" \
  "ASimDnsActivityLogs | where DnsQueryTypeName == 'SRV' and DstIpAddr == '10.66.2.13' | count"
kql_expect "Zeek ldap: RootDSE search" \
  "ASimNetworkSessionLogs | where EventOriginalType == 'ldap_search' | count"
kql_expect "Zeek Kerberos: AS-REQ username enumeration" \
  "ASimAuthenticationEventLogs | where EventProduct == 'Zeek' and LogonProtocol == 'Kerberos' and EventSubType == 'AS' | count"
kql_expect "Samba DC: logon attempt from the attacker" \
  "ASimAuthenticationEventLogs | where Dvc == 'dc' and SrcIpAddr == '10.66.2.100' | count"
kql_expect "Samba: logon attempt from the attacker" \
  "ASimAuthenticationEventLogs | where EventProduct == 'Samba' and SrcIpAddr == '10.66.2.100' | count"

echo "== detections: every rule must run, and the ones this run should trigger must fire"
if ! dc run --rm -T pipeline pta evaluate --require \
    tcp_port_scan host_discovery_sweep web_sensitive_file_probe \
    ssh_fingerprinting smb_null_session ai_agent_recon_burst \
    ldap_anonymous_rootdse ad_srv_record_enumeration kerberos_user_enumeration \
    password_policy_discovery domain_trust_enum rpc_endpoint_enum reverse_dns_sweep \
    adcs_endpoint_discovery; then
  echo "  FAIL  detection evaluation (see out/report.md)"; fail=1
fi

if [ "$fail" -ne 0 ]; then echo "SMOKE TEST FAILED"; exit 1; fi
echo "SMOKE TEST PASSED"
