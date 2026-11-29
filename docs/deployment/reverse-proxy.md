# Reverse proxy and TLS

`pubsecd` speaks plain HTTP on its public listener (`[public].bind`, default
`127.0.0.1:8080`). A reverse proxy in front of it terminates TLS for the host
in `instance.base_url`.

Whatever proxy you use, it must:

1. **Pass the `Host` header through unchanged.** HTTP signatures cover the
   `Host` header. Signed requests whose `Host` is not the host of
   `instance.base_url` are rejected with `401`, so a request signed for
   another server can't be replayed against yours.
2. **Leave the `Signature`, `Date` and `Digest` headers and the request body
   untouched.** Don't rewrite or compress requests on the way in.
3. **Forward everything** under the host name to `pubsecd`, including
   `/.well-known/webfinger`.
4. **Allow bodies of at least 4 MiB** (`[public].max_body_bytes`, default
   4194304). Peers send batches of up to 1000 objects per activity.
5. **Never forward the REST API** (port 8081). Only the public listener
   belongs behind the proxy.

The examples use `ti.example.net`. Replace it with your host name.

=== "nginx"

    ```sh
    apt install -y nginx certbot python3-certbot-nginx
    ```

    ```nginx title="/etc/nginx/sites-available/pubsecd"
    server {
        listen 80;
        listen [::]:80;
        server_name ti.example.net;
        location / { return 301 https://$host$request_uri; }
    }

    server {
        listen 443 ssl;
        listen [::]:443 ssl;
        server_name ti.example.net;

        ssl_certificate     /etc/letsencrypt/live/ti.example.net/fullchain.pem;
        ssl_certificate_key /etc/letsencrypt/live/ti.example.net/privkey.pem;

        client_max_body_size 4m;

        location / {
            proxy_pass http://127.0.0.1:8080;
            # Unchanged Host, as the client sent it: HTTP signatures cover it.
            proxy_set_header Host $http_host;
            proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
            proxy_set_header X-Forwarded-Proto https;
            proxy_read_timeout 60s;
        }
    }
    ```

    Get a certificate before enabling the TLS server block. For example,
    enable only the port-80 block first, then run:

    ```sh
    ln -s /etc/nginx/sites-available/pubsecd /etc/nginx/sites-enabled/
    certbot certonly --nginx -d ti.example.net
    nginx -t && systemctl reload nginx
    ```

=== "Caddy"

    Caddy obtains and renews certificates itself and passes `Host` through
    by default.

    ```sh
    apt install -y caddy
    ```

    ```caddy title="/etc/caddy/Caddyfile"
    ti.example.net {
        request_body {
            max_size 4MB
        }
        reverse_proxy 127.0.0.1:8080
    }
    ```

    ```sh
    caddy validate --config /etc/caddy/Caddyfile
    systemctl reload caddy
    ```

=== "Apache"

    ```sh
    apt install -y apache2 certbot python3-certbot-apache
    a2enmod proxy proxy_http ssl headers
    ```

    ```apache title="/etc/apache2/sites-available/pubsecd.conf"
    <VirtualHost *:80>
        ServerName ti.example.net
        Redirect permanent / https://ti.example.net/
    </VirtualHost>

    <VirtualHost *:443>
        ServerName ti.example.net

        SSLEngine on
        SSLCertificateFile    /etc/letsencrypt/live/ti.example.net/fullchain.pem
        SSLCertificateKeyFile /etc/letsencrypt/live/ti.example.net/privkey.pem

        LimitRequestBody 4194304

        # Unchanged Host: HTTP signatures cover it.
        ProxyPreserveHost On
        ProxyRequests Off
        ProxyPass        / http://127.0.0.1:8080/
        ProxyPassReverse / http://127.0.0.1:8080/
        RequestHeader set X-Forwarded-Proto "https"

        CustomLog ${APACHE_LOG_DIR}/pubsecd-access.log combined
    </VirtualHost>
    ```

    ```sh
    certbot certonly --apache -d ti.example.net
    a2ensite pubsecd
    apachectl configtest && systemctl reload apache2
    ```

=== "HAProxy"

    HAProxy expects certificate and key in one PEM file. This example uses
    certbot in standalone mode behind HAProxy for renewals.

    ```sh
    apt install -y haproxy certbot
    install -d -m 0750 /etc/haproxy/certs
    ```

    ```haproxy title="/etc/haproxy/haproxy.cfg (excerpt)"
    defaults
        mode http
        log global
        # The pubsec-haproxy-* fail2ban filters expect httplog.
        option httplog
        timeout connect 5s
        timeout client  60s
        timeout server  60s

    frontend http
        bind :80
        bind :::80
        acl acme path_beg /.well-known/acme-challenge/
        use_backend certbot if acme
        http-request redirect scheme https code 301 unless acme

    frontend https
        bind :443 ssl crt /etc/haproxy/certs/ alpn http/1.1
        bind :::443 ssl crt /etc/haproxy/certs/ alpn http/1.1
        option forwardfor
        http-request set-header X-Forwarded-Proto https
        # HAProxy forwards Host unchanged by default.
        use_backend pubsecd if { req.hdr(host),field(1,:) -i ti.example.net }

    backend pubsecd
        server pubsecd 127.0.0.1:8080 check

    backend certbot
        server certbot 127.0.0.1:8888
    ```

    Issue the first certificate and have every renewal rebuild the PEM file:

    ```sh title="/etc/letsencrypt/renewal-hooks/deploy/haproxy.sh"
    #!/bin/sh
    set -e
    for d in $RENEWED_LINEAGE; do
        name=$(basename "$d")
        cat "$d/fullchain.pem" "$d/privkey.pem" > "/etc/haproxy/certs/$name.pem"
        chmod 0640 "/etc/haproxy/certs/$name.pem"
    done
    systemctl reload haproxy
    ```

    ```sh
    chmod 0755 /etc/letsencrypt/renewal-hooks/deploy/haproxy.sh
    # First issuance, before HAProxy has a certificate to serve: stop it briefly.
    systemctl stop haproxy
    certbot certonly --standalone -d ti.example.net \
        --deploy-hook /etc/letsencrypt/renewal-hooks/deploy/haproxy.sh
    systemctl start haproxy
    haproxy -c -f /etc/haproxy/haproxy.cfg
    ```

    Later renewals run while HAProxy holds port 80 and reach certbot through
    the `certbot` backend. Add this line below `[renewalparams]` in
    `/etc/letsencrypt/renewal/ti.example.net.conf`:

    ```ini
    http01_port = 8888
    ```

    Then test it with `certbot renew --dry-run`.

## Verify

Once `pubsecd` is running ([Configure pubsecd](pubsecd.md)):

```sh
curl -s 'https://ti.example.net/.well-known/webfinger?resource=acct:feed@ti.example.net'
curl -s -H 'Accept: application/activity+json' https://ti.example.net/actor | head -c 400
```

Both must return JSON. If WebFinger works but federating with peers fails
with `401` in the `pubsecd` log, the proxy is most likely changing the `Host`
header.

## Using the access logs with fail2ban

`pubsec-fail2ban` ships filters for web server access logs, which catch
scanners and exploit attempts against your proxy:

- `pubsec-httpd-*` for Apache and nginx, which expect the **combined** log
  format (the default in Debian's nginx and in Apache's `combined`).
- `pubsec-haproxy-*` for HAProxy, which expect `option httplog` and read the
  systemd journal (`SYSLOG_IDENTIFIER=haproxy`).

Caddy writes JSON logs, which these filters don't parse. See
[pubsec-fail2ban](../components/pubsec-fail2ban.md#shipped-filters-and-jails).
