# Services scenario: file server. A user-space NFSv3 server (unfs3) with one read-only export
# for the lab network. showmount and nmap's nfs-showmount list it; nobody mounts it.
FROM alpine:3.20
RUN apk add --no-cache rpcbind \
 && apk add --no-cache --repository=https://dl-cdn.alpinelinux.org/alpine/edge/testing unfs3 \
 && mkdir -p /srv/backup \
 && echo "Practice-lab export. Nothing here is real." > /srv/backup/README.txt \
 && echo "/srv/backup 10.66.2.0/24(ro)" > /etc/exports
EXPOSE 111 2049
# rpcbind first: unfsd registers its NFS and MOUNT programs with it. -d keeps unfsd in front.
CMD ["/bin/sh", "-c", "rpcbind -w && exec unfsd -d -e /etc/exports"]
