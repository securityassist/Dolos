# Company scenario: the customer portal over HTTPS. Its certificate, made at build time so no key
# is in the repository, also names the address of the sign-in service behind the firewall.
FROM nginx:1.27-alpine
RUN apk add --no-cache openssl \
 && openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=portal.halden.lab" \
      -addext "subjectAltName=DNS:portal.halden.lab,DNS:signin.halden.lab,IP:10.66.3.38" \
      -keyout /etc/nginx/portal.key -out /etc/nginx/portal.crt
COPY portal.conf /etc/nginx/conf.d/default.conf
