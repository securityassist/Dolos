# A Windows-style domain controller for the practice lab: Samba as an Active Directory DC.
# It speaks the protocols recon tools aim at in Windows networks (DNS with the DC locator
# records, Kerberos, LDAP, SMB, MS-RPC) and logs every authentication as JSON.
FROM alpine:3.20
RUN apk add --no-cache samba-dc
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh && mkdir -p /var/log/samba
EXPOSE 53 88 135 139 389 445 464 636 3268
CMD ["/entrypoint.sh"]
