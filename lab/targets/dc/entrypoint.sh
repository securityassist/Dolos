#!/bin/sh
# Provision a fresh, fictional domain (DOLOS.LAB, or the one in LAB_REALM) on every start, then
# run the DC.
set -eu
realm=${LAB_REALM:-DOLOS.LAB}
ip=${LAB_HOST_IP:-10.66.2.13}
if [ ! -f /var/lib/samba/private/sam.ldb ]; then
  [ -f /etc/samba/smb.conf ] && mv /etc/samba/smb.conf /etc/samba/smb.conf.dist
  # A random administrator password nobody needs: the lab only does read-only recon.
  pass="Dl$(head -c 18 /dev/urandom | od -An -tx1 | tr -d ' \n')!9"
  samba-tool domain provision \
    --realm="$realm" --domain="${LAB_DOMAIN:-DOLOS}" --server-role=dc --dns-backend=SAMBA_INTERNAL \
    --host-name=dc --host-ip="$ip" --adminpass="$pass" \
    --option="acl_xattr:security_acl_name = user.NTACL" \
    --option="log file = /var/log/samba/samba.log" \
    --option="max log size = 0" \
    --option="log level = 1 auth_json_audit:3" \
    --option="dns forwarder = $ip" >/dev/null
  # A few fictional accounts, so the directory looks lived-in.
  for u in a.jansen b.devries c.bakker svc-backup; do
    samba-tool user create "$u" "$pass" --must-change-at-next-login >/dev/null 2>&1 || true
  done
  # Assumed-breach mode (opt-in): one low-privileged account with a known password, like the
  # account a real intruder would have after phishing. The lab is isolated and fictional, so
  # a fixed password here is safe. Give svc-backup a service principal name, so it is
  # kerberoastable and ad_spn_accounts has something to find.
  samba-tool user create svc-recon 'LabRecon!2026' >/dev/null 2>&1 || true
  samba-tool user setexpiry svc-recon --noexpiry >/dev/null 2>&1 || true
  samba-tool user create svc-sql 'LabSql!2026x' >/dev/null 2>&1 || true
  samba-tool user setexpiry svc-sql --noexpiry >/dev/null 2>&1 || true
  samba-tool spn add "MSSQLSvc/dc.$(echo "$realm" | tr A-Z a-z):1433" svc-sql >/dev/null 2>&1 || true
fi
exec samba --foreground --no-process-group
