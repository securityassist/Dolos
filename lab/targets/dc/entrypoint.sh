#!/bin/sh
# Provision a fresh, fictional domain (DOLOS.LAB) on every start, then run the DC.
set -eu
if [ ! -f /var/lib/samba/private/sam.ldb ]; then
  [ -f /etc/samba/smb.conf ] && mv /etc/samba/smb.conf /etc/samba/smb.conf.dist
  # A random administrator password nobody needs: the lab only does read-only recon.
  pass="Dl$(head -c 18 /dev/urandom | od -An -tx1 | tr -d ' \n')!9"
  samba-tool domain provision \
    --realm=DOLOS.LAB --domain=DOLOS --server-role=dc --dns-backend=SAMBA_INTERNAL \
    --host-name=dc --host-ip=10.66.2.13 --adminpass="$pass" \
    --option="acl_xattr:security_acl_name = user.NTACL" \
    --option="log file = /var/log/samba/samba.log" \
    --option="max log size = 0" \
    --option="log level = 1 auth_json_audit:3" \
    --option="dns forwarder = 10.66.2.13" >/dev/null
  # A few fictional accounts, so the directory looks lived-in.
  for u in a.jansen b.devries c.bakker svc-backup; do
    samba-tool user create "$u" "$pass" --must-change-at-next-login >/dev/null 2>&1 || true
  done
fi
exec samba --foreground --no-process-group
