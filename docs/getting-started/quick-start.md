# Quick start

This page runs Traefik, CrowdSec and a demo service with Docker Compose, then bans your own IP to see the plugin at work.

You need Docker with the Compose plugin, and ports `8000` and `8080` free.

## 1. Get the demo

```bash
git clone https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin.git
cd crowdsec-bouncer-traefik-plugin
```

The repository's `docker-compose.yml` starts:

- **traefik**, with the plugin downloaded from the Traefik plugin catalog, listening on `:8000` (web) and `:8080` (dashboard);
- two **whoami** services on `/foo` and `/bar`, protected by the `crowdsec` middleware (default `live` mode, with AppSec enabled);
- **crowdsec**, which reads Traefik's access logs and serves the Local API (LAPI) and the AppSec component.

## 2. Create a bouncer key

The plugin authenticates to the CrowdSec LAPI with an API key. In the demo, CrowdSec registers it at startup from the `BOUNCER_KEY_TRAEFIK` environment variable, and the middleware reads it from the `crowdsecLapiKey` label. Both must hold the same value.

Generate one and put it in place of both `FIXME-LAPI-KEY-1=` in `docker-compose.yml`:

```bash
openssl rand -hex 32
```

```yaml
services:
  whoami2:
    labels:
      - "traefik.http.middlewares.crowdsec.plugin.bouncer.crowdseclapikey=<your key>"
  crowdsec:
    environment:
      BOUNCER_KEY_TRAEFIK: <your key>
```

!!! info "Already running CrowdSec?"

    Create the key on CrowdSec instead, and copy the value it prints:

    ```bash
    docker exec crowdsec cscli bouncers add traefik-bouncer
    ```

## 3. Start the stack

```bash
make run    # or: docker compose up -d
```

Check that the plugin works:

```console
$ curl -s http://localhost:8000/foo
Hostname: 2c00d62a45e7
IP: 127.0.0.1
IP: 172.18.0.3
RemoteAddr: 172.18.0.4:38314
GET /foo HTTP/1.1
Host: localhost:8000
User-Agent: curl/8.18.0
Accept: */*
Accept-Encoding: gzip
X-Forwarded-For: 172.18.0.1
X-Forwarded-Host: localhost:8000
X-Forwarded-Port: 8000
X-Forwarded-Proto: http
X-Forwarded-Server: c12b0bdfc680
X-Real-Ip: 172.18.0.1
```

Open the Traefik dashboard at <http://localhost:8080/dashboard/>: the `crowdsec@docker` middleware is listed with the plugin settings.

![The bouncer middleware in the Traefik dashboard](../assets/images/traefik-dashboard-middleware.png){ loading=lazy }

## 4. Ban yourself

Find the IP Traefik sees for you, the `X-Real-Ip` line in the whoami answer (`172.18.0.1` above, the Docker gateway), then add a decision on it:

```bash
docker exec crowdsec cscli decisions add --ip 172.18.0.1 --duration 10m
```

Requests are now refused. The demo middleware runs in `live` mode, which caches the previous "no decision" answer for up to `defaultDecisionSeconds` (60 s), so allow up to a minute:

```console
$ curl -i http://localhost:8000/foo
HTTP/1.1 403 Forbidden
```

And CrowdSec lists the decision:

```console
$ docker exec crowdsec cscli decisions list
+----+--------+---------------+-------------------------------+--------+---------+----+--------+------------+----------+
| ID | Source |  Scope:Value  |             Reason            | Action | Country | AS | Events | expiration | Alert ID |
+----+--------+---------------+-------------------------------+--------+---------+----+--------+------------+----------+
| 1  | cscli  | Ip:172.18.0.1 | manual 'ban' from 'localhost' | ban    |         |    | 1      | 9m48s      | 2        |
+----+--------+---------------+-------------------------------+--------+---------+----+--------+------------+----------+
```

!!! tip "Prefer a page to an empty 403"

    Browsers show an empty `403` as a blank page. Set [`banFilePath`](../guides/ban-page.md) to answer with an HTML page instead.

Try a captcha decision instead:

```bash
docker exec crowdsec cscli decisions delete --ip 172.18.0.1
docker exec crowdsec cscli decisions add --ip 172.18.0.1 --duration 10m --type captcha
```

Without a captcha provider configured, the plugin applies a ban instead. See the [captcha guide](../guides/captcha.md) to set one up.

The demo also enables AppSec, but its routers only match the exact paths `/foo` and `/bar`. To try the WAF, run the [AppSec example](../guides/appsec.md#try-it).

## 5. Clean up

```bash
docker exec crowdsec cscli decisions delete --ip 172.18.0.1
docker compose down -v
```

## Next steps

- [Install the plugin](installation.md) in your own Traefik.
- Choose an [operating mode](../concepts/modes.md).
- Add the [AppSec WAF](../guides/appsec.md), a [captcha](../guides/captcha.md) or a [custom ban page](../guides/ban-page.md).
