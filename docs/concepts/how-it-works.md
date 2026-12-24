# How it works

## The pieces

```mermaid
flowchart TB
    subgraph Traefik
        EP[Entrypoint] r1@--> MW[Bouncer middleware]
        MW r2@--> SVC[Your services]
        MW <--> CACHE[(Cache<br/>memory or Redis)]
    end
    subgraph CrowdSec
        AG[Agent<br/>parsers + scenarios] l2@--> LAPI[Local API]
        APPSEC[AppSec component]
        LAPI <--> CAPI[(Central API<br/>community blocklist)]
    end
    EP l1@-- access logs --> AG
    LAPI d1@-- "decisions (stream / live)" --> MW
    MW r3@-- "request copy" --> APPSEC
    MW -. "alone mode only" .-> CAPI
    r1@{ animation: fast }
    r2@{ animation: fast }
    r3@{ animation: fast }
    l1@{ animation: slow }
    l2@{ animation: slow }
    d1@{ animation: slow }
```

| Component | Role |
| --- | --- |
| **CrowdSec agent** | Reads logs (Traefik access logs, SSH, ...), matches them against scenarios and raises alerts. |
| **Local API (LAPI)** | Turns alerts into **decisions** (`ban` or `captcha` an IP for a duration), stores them and serves them to bouncers. It also receives the community blocklist from the Central API. |
| **AppSec component** | A WAF: it inspects a request (method, URI, headers, body) against virtual patching and generic rules, and answers allow, ban, captcha or challenge. |
| **Bouncer (this plugin)** | Runs inside Traefik for each request: looks up the client IP's decision and, when enabled, asks AppSec about the request. |

## What happens on a request

1. **Client IP.** The plugin takes the client IP from the TCP peer, or from the [`forwardedHeadersCustomName`](../guides/behind-proxy.md) header when the peer is in `forwardedHeadersTrustedIps`, or from any peer when that list is empty.
2. **Trusted clients.** If that client IP is in [`clientTrustedIps`](../guides/trusted-ips.md), the request goes through without any check.
3. **IP decision.** Depending on the [mode](modes.md), the plugin reads the decision from its cache or asks the LAPI. A `ban` gets `remediationStatusCode` (`403`); a `captcha` gets the captcha page unless the client solved one recently.
4. **AppSec.** If `crowdsecAppsecEnabled` is set, the plugin forwards the request to AppSec, which may block it even though the IP has no decision.
5. **Forward.** The request reaches your service.

## The cache

In `live`, `stream` and `alone` modes, the plugin keeps decisions in a cache:

- **in memory** by default, inside the Traefik process, lost on restart;
- **in Redis** with [`redisCacheEnabled`](../guides/redis-cache.md), which lets several Traefik instances share it and survives restarts.

The cache is shared by every CrowdSec middleware of a Traefik instance: an IP banned on one router is banned on all of them.

## What leaves Traefik

| Destination | When | Content |
| --- | --- | --- |
| LAPI `/v1/decisions/stream` | Every `updateIntervalSeconds` in `stream` mode | The full list on the first call, then only the changes |
| LAPI `/v1/decisions` | Per uncached IP in `live` mode, every request in `none` mode | The client IP |
| AppSec | When enabled, every request that passed the IP check, except [excluded locations](../guides/appsec.md#excluded-locations) | Method, URI, headers and up to `crowdsecAppsecBodyLimit` bytes of body |
| LAPI `/v1/usage-metrics` | Every `metricsUpdateIntervalSeconds`, unless `0`. Never in `appsec` mode; to the CAPI in `alone` mode | Requests processed, and dropped by decision origin |
| CrowdSec CAPI | Every 2 hours in `alone` mode | Login and blocklist download |
| Captcha provider | When a client submits a captcha | The captcha response, for verification |
