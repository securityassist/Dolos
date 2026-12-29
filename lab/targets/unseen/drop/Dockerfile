# Unseen scenario: an FTP server and an rsync daemon. Nobody can log in to either, and rsync only
# lists its modules; both are read-only. An old release on purpose: rsync 3.1.3, as on many storage
# devices. Do not update it: the published results are of this lab. (vsftpd refuses a configuration
# that root does not own, so compose copies it in at start.)
FROM alpine:3.12
RUN apk add --no-cache vsftpd rsync && mkdir -p /srv/drop \
 && echo "Practice-lab file. Nothing here is real." > /srv/drop/README.txt
