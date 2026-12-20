FROM alpine:3.20
RUN apk add --no-cache openssh-server \
 && ssh-keygen -A \
 && mkdir -p /var/log/ssh
COPY sshd_config /etc/ssh/sshd_config
EXPOSE 22
# sshd logs to syslog; busybox syslogd writes it to a file the host can read, in the classic
# auth.log format ("Dec 16 16:14:35 ssh auth.info sshd[12]: ..."), so the parser that reads
# the lab also reads real Linux servers. The file is pre-created world-readable.
CMD ["/bin/sh", "-c", "touch /var/log/ssh/auth.log && chmod 644 /var/log/ssh/auth.log && syslogd -O /var/log/ssh/auth.log -s 0 && exec /usr/sbin/sshd -D"]
