# AppSec (WAF)

The CrowdSec [AppSec component](https://doc.crowdsec.net/docs/next/appsec/intro/) is a Web Application Firewall. With AppSec enabled, the plugin forwards each request (method, URI, headers and body) to it and blocks the request when AppSec says so, even if the IP has no decision.

It brings:

- low-effort **virtual patching** of known CVEs;
- support for your legacy **ModSecurity** rules;
- **behaviour detection**: AppSec events feed CrowdSec scenarios, which can ban repeat offenders.

| Requirement | Version |
| --- | --- |
| CrowdSec | 1.6.0+ |
| Plugin | 1.2.0+ |
| Traefik | v3.7.13+ or v2.11.57+ (earlier versions miss `readTimeout` on HTTP/3, GHSA-7ghq-v6jf-g56c, and forward request trailers filled by the body read, GHSA-v67p-phpq-fc8x) |

## 1. Enable AppSec in CrowdSec

Install the rules and add an AppSec acquisition:

```bash
cscli collections install crowdsecurity/appsec-virtual-patching crowdsecurity/appsec-generic-rules
```

```yaml title="/etc/crowdsec/acquis.yaml"
--8<-- "examples/appsec-enabled/acquis.yaml"
```

## 2. Enable AppSec in the plugin

```yaml
crowdsecAppsecEnabled: true
crowdsecAppsecHost: crowdsec:7422
```

The plugin reuses the LAPI key. Set `crowdsecAppsecKey` if AppSec should use another one.

To check only requests, with no IP decisions (for example when a firewall bouncer already handles IPs), use `crowdsecMode: appsec`.

## Try it

```bash
make run_appsec
curl -i http://localhost:8000/foo          # 200
curl -i http://localhost:8000/foo/rpc2     # 403, blocked by virtual patching
```

On the stack used for these docs, which also sets `banFilePath` and `remediationHeadersCustomName: cs-remediation` (`make run_appsec` sets neither), a request to `/.env` is blocked by `crowdsecurity/vpatch-env-access`, and CrowdSec raises an alert:

```console
$ curl -i http://localhost:8000/foo/.env
HTTP/1.1 403 Forbidden
Cache-Control: no-store, private
Content-Type: text/html; charset=utf-8
Cs-Remediation: ban

$ docker exec crowdsec cscli alerts list
+----+---------------+-----------------------------------+---------+----+-----------+----------------------+-------+
| ID |     value     |               reason              | country | as | decisions |      created_at      |  kind |
+----+---------------+-----------------------------------+---------+----+-----------+----------------------+-------+
| 11 | Ip:172.18.0.1 | crowdsecurity/vpatch-env-access   |         |    |           | 2026-12-10T19:56:33Z | waf   |
```

??? example "examples/appsec-enabled/docker-compose.yml"

    ```yaml
    --8<-- "examples/appsec-enabled/docker-compose.yml"
    ```

## Failure handling

| Option | Default | Effect |
| --- | --- | --- |
| `crowdsecAppsecUnreachableBlock` | `true` | Block when AppSec cannot be reached (connection error, timeout, `502`, `503`, `504`). With `false`, let the request through uninspected |
| `crowdsecAppsecFailureBlock` | `true` | Block when AppSec answers an unexpected [status](https://docs.crowdsec.net/docs/next/appsec/protocol#response-code) (logged at INFO) |
| `crowdsecAppsecTimeoutMilliseconds` | `0` (= `httpTimeoutSeconds`) | Timeout of the whole AppSec call. Size it for AppSec under load: with its default single routine, a few large concurrent uploads delay every other request by hundreds of milliseconds |

## Request bodies

| Option | Default | Effect |
| --- | --- | --- |
| `crowdsecAppsecBodyLimit` | `10485760` (10 MB) | Only the first bytes are sent to AppSec. If the client aborts its upload, the request gets `499` (client gone) or `400`, and is not counted as blocked |
| `crowdsecAppsecUnreadableBodyBlock` | `true` | What to do with a body that cannot be buffered: an HTTP/2 or HTTP/3 `POST`, `PUT` or `PATCH` without `Content-Length` whose `Content-Type` is gRPC or a Connect stream. `true` blocks it; `false` sends headers only to AppSec |

!!! warning "Upgrading from 1.3.x"

    The body limit defaults to 10 MB since 1.4.0.

!!! info "gRPC and streaming requests"

    - gRPC, unary calls included, is blocked with the default `crowdsecAppsecUnreadableBodyBlock: true`. Rather than setting it to `false` (any client can then skip body inspection by choosing that `Content-Type`), list your gRPC services in `crowdsecAppsecExcludedLocations`, bound to their host.
    - Any other long-lived request stream makes the plugin wait for a body that never ends: the request fails after Traefik's `readTimeout` (60 s by default). Exclude its location.
    - Other HTTP/2 and HTTP/3 `POST`, `PUT` and `PATCH` bodies without `Content-Length` (including `application/grpc-web*`) are read up to the limit and inspected. With any other method (`DELETE`, `GET`, ...), such a body is **not inspected**: AppSec only gets the method, URI and headers.

## Excluded locations

`crowdsecAppsecExcludedLocations` skips AppSec for some requests, such as large uploads or machine-to-machine APIs where rules mostly raise false positives. The body is neither buffered nor sent to AppSec, and `crowdsecAppsecUnreadableBodyBlock` does not apply. **LAPI decisions still apply** to them.

```yaml
crowdsecAppsecExcludedLocations:
  - /healthz                     # this path, on every host
  - registry.example.com         # every path on this host
  - registry.example.com/v2/     # below this path, on this host
```

Matching rules:

- `/healthz` matches `/healthz` and everything below, like `/healthz/live`, but not `/healthzfoo`. An entry ending with `/` only matches below it.
- An entry without a host applies to every host. The host is case-insensitive, without trailing dot. An entry with a port only matches requests whose `Host` carries that port; an entry without a port matches any port.
- No wildcards, no regular expressions. The path is case-sensitive; the query string is ignored.
- The path is the one the middleware receives: a middleware that runs before, such as `stripPrefix`, changes it.
- For an entry with a path, a request is only excluded when its path can be read one way only: no percent-encoding, no `.`, `..` or empty segment, no segment made only of dots, and only ASCII letters, digits and `-._~!$&'()+,=:@/`. So `/healthz/..;/admin`, `/healthz%2F..%2Fadmin` or `/healthz/%252e%252e/admin` are inspected, not excluded, with `sanitizePath: false` too.
- `/crowdsec-internal/challenge/` is always sent to AppSec, so bot detection keeps working on an excluded host.

!!! danger "Every entry is a WAF bypass"

    - **It matches requests, not routers.** Any router that receives a matching host and path skips AppSec, including a catch-all ``PathPrefix(`/`)`` router or a `HostRegexp` that also answers that host. An entry without a host, such as `/v2/`, excludes the `/v2/` of every application behind the middleware. Prefer narrow entries bound to a host.
    - **AppSec never sees excluded requests**: no in-band or out-of-band rule, and no scenario built on AppSec events, reacts to them. Scenarios that read Traefik's access logs still see them.
    - Some backends take the path from a header such as `X-Original-URL` or `X-Rewrite-URL`: behind them, a request to an excluded path can reach another resource uninspected. AppSec does not route on these headers either, so strip them in front of such a backend whether or not you exclude anything.

This differs from `EXCLUDE_LOCATION` in the nginx and HAProxy Lua bouncers, which skips the whole bouncer. In `crowdsecMode: appsec`, there is no LAPI check, so an excluded request is not checked at all.

## Per-router AppSec

Each middleware uses its own `crowdsecAppsec*` options, like its other per-request options (ban page, captcha, trusted IPs, ...). Only the decision cache, the stream and metrics updates, and their settings are shared. You can attach a middleware with `crowdsecAppsecEnabled: false` to some routers and one with AppSec to others.

## Over HTTPS

See [AppSec over HTTPS](lapi-authentication.md#appsec-over-https).
