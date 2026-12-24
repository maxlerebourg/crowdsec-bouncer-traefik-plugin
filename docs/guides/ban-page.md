# Custom ban page

By default a banned request gets an empty `403`. Some browsers show it as a blank page, which users can mistake for a server error. With `banFilePath`, the plugin answers with your own page instead.

<iframe class="cs-ban-page" src="../assets/ban.html" title="The bundled ban page" loading="lazy"></iframe>

## Set it up

1. [Download `ban.html`](https://raw.githubusercontent.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/main/ban.html), or write your own, and mount it into Traefik:

    ```yaml title="docker-compose.yml"
    services:
      traefik:
        volumes:
          - ./ban.html:/ban.html:ro
    ```

2. Point the middleware to it:

    ```yaml
    banFilePath: /ban.html
    ```

The `Content-Type` comes from the file extension, so a `ban.json` answers with `application/json`, handy for APIs.

The status code stays `remediationStatusCode` (`403` by default), except for AppSec bans, which use the `http_status` of the AppSec response.

## Placeholders

The file is a Go template. These placeholders are replaced on each response:

| Placeholder | Value |
| --- | --- |
| `{{ .ClientIP }}` | The IP the decision applies to |
| `{{ .RemediationReason }}` | Why the request was blocked: `LAPI` (IP decision, or LAPI unreachable in `live` and `none` mode), `APPSEC` (WAF, or AppSec unreachable) or `TECHNICAL_ISSUE` (Redis error, failed updates in `stream` and `alone` mode, unreadable client IP) |
| `{{ .TraceID }}` | Value of the request header named by `traceHeadersCustomName`, such as `X-Request-ID` |

For example, to tell your users why they are blocked:

```html
<p>Your IP address {{ .ClientIP }} was blocked.</p>
<p>Reason: {{ .RemediationReason }}</p>
```

!!! warning "Only use a request ID set by your own infrastructure"

    `{{ .TraceID }}` is copied from a request header as is. Point `traceHeadersCustomName` at a header that a proxy in front of Traefik always sets or overwrites, not one the client chooses.

!!! tip "Content-Security-Policy"

    A `headers` middleware listed before the bouncer also applies its Content-Security-Policy to the ban page. Listed after the bouncer, it does not: write the policy you need in the template.

## Try it

```bash
make run_custom_ban_page
docker exec crowdsec cscli decisions add --ip 10.0.0.20 -d 4h --type ban
```

Replace `10.0.0.20` with the IP Traefik sees for you, then open <http://localhost:8000/foo>.

??? example "examples/custom-ban-page/docker-compose.yml"

    ```yaml
    --8<-- "examples/custom-ban-page/docker-compose.yml"
    ```
