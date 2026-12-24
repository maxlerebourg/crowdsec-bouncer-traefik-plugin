# AppSec bot detection

AppSec bot detection, added in CrowdSec 1.8.0, answers every request that has no valid challenge cookie with a **challenge page**, except known good bots and the paths of the exclusion configs. The browser solves a proof of work, gets a cookie, and its next requests go through. Exclude your API clients and monitoring: they cannot solve it. The plugin relays what AppSec sends back: status code, body, cookies and headers.

| Requirement | Version |
| --- | --- |
| CrowdSec | 1.8.0+ |
| Plugin | 1.8.0+ |

!!! warning "CrowdSec host requirements"

    The machine running CrowdSec must be `arm64`, or `amd64` with SSE4.1, and must let CrowdSec map executable memory, which W^X hardening, seccomp or SELinux can deny. Clients need JavaScript and cookies.

CrowdSec documentation: [intro](https://docs.crowdsec.net/docs/appsec/bot_detection/intro), [enable](https://docs.crowdsec.net/docs/appsec/bot_detection/enable), [challenge protocol](https://docs.crowdsec.net/docs/appsec/bot_detection/challenge_protocol).

## Three things that fail silently

### 1. Route `/crowdsec-internal` through the middleware

The challenge page loads its fingerprint script (`/crowdsec-internal/challenge/fpscanner.js`) and proof-of-work worker from `/crowdsec-internal/challenge/...`, an absolute path. Every router protected by the middleware must also match that prefix, otherwise the script 404s, the challenge never completes, and nothing is logged:

```yaml
- "traefik.http.routers.my-router.rule=PathPrefix(`/my-app`) || PathPrefix(`/crowdsec-internal`)"
```

Your backend never sees these requests: the plugin forwards them to AppSec and returns its answer, or `404` when AppSec does not serve them. When AppSec is unreachable they get a `403`, or a `404` with `crowdsecAppsecUnreachableBlock: false`. CrowdSec requires the bouncer to forward `/crowdsec-internal/challenge/*` unchanged. Clients in `clientTrustedIps` bypass the plugin, so they are the only exception.

### 2. Keep `crowdsecAppsecBodyLimit` above 0

The solved proof is POSTed to `/crowdsec-internal/challenge/submit`, and AppSec must receive the form in full. With `0`, or a too small limit, the proof is cut, rejected, and the visitor is challenged forever. The default 10 MB is fine.

### 3. Load the config that calls `SendChallenge()`

The acquisition must load `appsec-bot-challenge-scoring`; the `-balanced` variant only carries the rejection threshold. The wildcard from CrowdSec's guide picks up both, and the exclusion configs of the collection:

```yaml title="/etc/crowdsec/acquis.yaml"
--8<-- "examples/bot-detection/acquis.yaml"
```

`WAF challenge runtime initialized` in CrowdSec's logs means the configuration is right.

## Content-Security-Policy

The challenge runs an inline script and a `blob:` worker, so AppSec sends it with its own policy:

```text
default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; worker-src 'self' blob:;
```

The plugin replaces any policy already set on the response, as the [challenge protocol](https://docs.crowdsec.net/docs/appsec/bot_detection/challenge_protocol#requirements-for-a-remediation-component) requires. But Traefik's `headers` middleware applies its headers when the response is written, **after** the plugin: listed before the bouncer, it overwrites the challenge's policy with yours, and the page stays blank with *Refused to execute inline script* or *Refused to create a worker* in the console.

Put your CSP in a `headers` middleware listed **after** the bouncer; other security headers can stay before it:

```yaml
- "traefik.http.routers.my-router.middlewares=security-headers@docker,crowdsec@docker,csp@docker"
- "traefik.http.middlewares.security-headers.headers.frameDeny=true"
- "traefik.http.middlewares.csp.headers.contentSecurityPolicy=default-src 'self'"
```

See also CrowdSec's [Content-Security-Policy notes](https://docs.crowdsec.net/docs/appsec/bot_detection/enable#content-security-policy).

## Try it

```bash
make run_bot_detection
```

Open <http://localhost:8000/foo> in a browser: challenge page, then whoami. `curl` gets the same page but cannot solve it, which is the point.

A client that fails the fingerprint scoring is told so, rather than silently blocked:

![Challenge rejected](../assets/images/bot-challenge-rejected.png){ loading=lazy }

??? example "examples/bot-detection/docker-compose.yml"

    ```yaml
    --8<-- "examples/bot-detection/docker-compose.yml"
    ```

## Troubleshooting

```bash
docker exec crowdsec cscli metrics show appsec
```

`Ch. Requested` at 0 while `Processed` grows means requests reach AppSec but nothing challenges them: the acquisition is wrong, not the bouncer.

![cscli metrics show appsec](../assets/images/cscli-metrics-appsec.png){ loading=lazy }
