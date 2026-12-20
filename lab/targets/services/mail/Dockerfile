# Services scenario: mail. Postfix with its defaults for VRFY (answered) and a few local
# accounts, so SMTP user enumeration has something to find. It accepts no mail from outside:
# mynetworks is this host only, and it relays for nobody.
FROM alpine:3.20
RUN apk add --no-cache postfix \
 && for u in info support helpdesk j.smith; do adduser -D -H -s /sbin/nologin "$u"; done \
 && postconf -e "myhostname = mail.branch.lab" "mydomain = branch.lab" \
      "inet_interfaces = all" "inet_protocols = ipv4" "mynetworks = 127.0.0.0/8" \
      "mydestination = \$myhostname, \$mydomain, localhost" \
      "smtpd_banner = \$myhostname ESMTP" "disable_vrfy_command = no" \
      "maillog_file = /var/log/mail/mail.log" \
 && newaliases && mkdir -p /var/log/mail
EXPOSE 25
CMD ["postfix", "start-fg"]
