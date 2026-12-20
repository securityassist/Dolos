FROM alpine:3.20
RUN apk add --no-cache samba \
 && mkdir -p /srv/public /var/log/samba \
 && echo "Practice-lab file share. Nothing here is real." > /srv/public/README.txt \
 && chmod -R a+rX /srv/public
COPY smb.conf /etc/samba/smb.conf
EXPOSE 445
CMD ["smbd", "--foreground", "--no-process-group"]
