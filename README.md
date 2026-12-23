![GitHub](https://img.shields.io/github/license/maxlerebourg/crowdsec-bouncer-traefik-plugin)
![GitHub go.mod Go version](https://img.shields.io/github/go-mod/go-version/maxlerebourg/crowdsec-bouncer-traefik-plugin)
![GitHub tag (latest SemVer)](https://img.shields.io/github/v/tag/maxlerebourg/crowdsec-bouncer-traefik-plugin)
[![Build Status](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/actions/workflows/go-cross.yml/badge.svg)](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/actions)
[![Go Report Card](https://goreportcard.com/badge/github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin)](https://goreportcard.com/badge/github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin)

# Crowdsec Bouncer Traefik plugin

> New! This plugin now supports [AppSec](https://doc.crowdsec.net/docs/next/appsec/intro/) feature including virtual patching and capabilities support for your legacy ModSecurity rules.

This plugin aims to implement a Crowdsec Bouncer in a Traefik plugin.

> [CrowdSec](https://www.crowdsec.net/) is an open-source and collaborative IPS (Intrusion Prevention System) and a security suite.
> We leverage local behavior analysis and crowd power to build the largest CTI network in the world.

The purpose is to enable Traefik to authorize or block requests from IPs based on their reputation and behavior.

The Crowdsec utility will provide the community blocklist which contains highly reported and validated IPs banned from the Crowdsec network.

When used with Crowdsec it will leverage the local API which will analyze Traefik logs and take decisions on the requests made by users/bots. Malicious actors will be banned based on patterns used against your website.

Appsec feature is supported from plugin version 1.2.0 and Crowdsec 1.6.0.

Appsec bot detection is supported from plugin version 1.8.0 and Crowdsec 1.8.0.

With AppSec, use Traefik v3.7.13+ (or v2.11.57+): older versions do not apply `readTimeout` to HTTP/3 (GHSA-7ghq-v6jf-g56c) and forward request trailers that the plugin's body read fills in (GHSA-v67p-phpq-fc8x).

The AppSec Component offers:

- Low-effort virtual patching capabilities.
- Support for your legacy ModSecurity rules.
- Combining classic WAF benefits with advanced CrowdSec features for otherwise difficult advanced behavior detection.

More information on appsec in the [Crowdsec Documentation](https://doc.crowdsec.net/docs/next/appsec/intro/).

Remediation offered by [Crowdsec](https://docs.crowdsec.net/u/bouncers/intro) and supported by the plugin can be either `ban` or `captcha`.  
For the `ban` remediation the user will be blocked in Traefik (HTTP 403).  
For the `captcha` remediation, the user will be redirected to a page to complete a captcha challenge.

On successful completion, he will be cleaned for a specified period of time before a new resolution challenge is expected if Crowdsec still has a decision to verify the user behavior. See the example captcha for more information and configuration instructions.  
The following captcha providers are supported now:

- [hcaptcha](https://www.hcaptcha.com/)
- [recaptcha](https://www.google.com/recaptcha/about/)
- [turnstile](https://www.cloudflare.com/products/turnstile/)
- [custom/wicketkeeper](https://github.com/a-ve/wicketkeeper)

There are 5 operating modes (CrowdsecMode) for this plugin:

| Mode   | Description                                                                                                                                                                                                                                                                                           |
| ------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| none   | If the client IP is on ban list, it will get a http code 403 response. Otherwise, request will continue as usual. All request call the Crowdsec LAPI                                                                                                                                                  |
| live   | If the client IP is on ban list, it will get a http code 403 response. Otherwise, request will continue as usual. The bouncer can leverage use of a local cache in order to reduce the number of requests made to the Crowdsec LAPI. It will keep in cache the status for each IP that makes queries. |
| stream | Stream Streaming mode allows you to keep in the local cache only the Banned IPs, every requests that does not hit the cache is authorized. Every minute, the cache is updated with news from the Crowdsec LAPI.                                                                                       |
| alone  | Standalone mode, similar to the streaming mode but the blacklisted IPs are fetched on the CAPI. Every 2 hours, the cache is updated with news from the Crowdsec CAPI. It does not include any locally banned IP, but can work without a crowdsec service.                                             |
| appsec | Disable Crowdsec IP checking but apply Crowdsec Appsec checking. This mode is intended to be used when Crowdsec IP checking is applied at the Firewall Level.                                                                                                                                         |

The `streaming mode` is recommended for performance, decisions are updated every 60 sec by default and that's the only communication between Traefik and Crowdsec. Every request that happens hits the cache for quick decisions.

The cache can be local to Traefik in memory or using a separate Redis instance.

Below are Mermaid diagrams detailing how each mode works:

<details><summary>Mode none workflow</summary>

> A Ban decision exists in CrowdsecLAPI

```mermaid
sequenceDiagram
    participant User
    participant TraefikPlugin
    User->>TraefikPlugin: Can I access that webpage
    create participant CrowdsecLAPI
    TraefikPlugin-->>CrowdsecLAPI: Does the User IP has a Crowdsec Decision ?
    destroy CrowdsecLAPI
    CrowdsecLAPI-->>TraefikPlugin: Yes a ban Decision
    TraefikPlugin->>User: No, HTTP 403
```

> No decision in CrowdsecLAPI

```mermaid
sequenceDiagram
    participant User
    participant TraefikPlugin
    User->>TraefikPlugin: Can I access that webpage
    create participant CrowdsecLAPI
    TraefikPlugin-->>CrowdsecLAPI: Does the User IP has a crowdsec decision ?
    destroy CrowdsecLAPI
    CrowdsecLAPI-->>TraefikPlugin: Nothing, all good!
    destroy TraefikPlugin
    TraefikPlugin->>Webserver: Forwarding this HTTP Request from User
    Webserver->>User: HTTP Response
```

</details>

<details><summary>Mode live workflow</summary>

> A Ban decision exists in CrowdsecLAPI but not in cache

```mermaid
sequenceDiagram
    participant User
    participant TraefikPlugin
    User->>TraefikPlugin: Can I access that webpage
    create participant PluginCache
    TraefikPlugin-->>PluginCache: Does the User IP has a crowdsec decision ?
    PluginCache-->>TraefikPlugin: Nothing, all good!
    create participant CrowdsecLAPI
    TraefikPlugin-->>CrowdsecLAPI: Does the User IP has a crowdsec decision ?
    destroy CrowdsecLAPI
    CrowdsecLAPI-->>TraefikPlugin: Yes a ban Decision
    TraefikPlugin-->>PluginCache: Store the information for this IP for DefaultDecisionSeconds
    destroy PluginCache
    PluginCache-->>TraefikPlugin: Done
    TraefikPlugin->>User: No, HTTP 403
```

> No decision in cache

```mermaid
sequenceDiagram
    participant User
    participant TraefikPlugin
    User->>TraefikPlugin: Can I access that webpage
    create participant PluginCache
    TraefikPlugin-->>PluginCache: Does the User IP has a crowdsec decision ?
    PluginCache-->>TraefikPlugin: Nothing, all good!
    create participant CrowdsecLAPI
    TraefikPlugin-->>CrowdsecLAPI: Does the User IP has a crowdsec decision ?
    destroy CrowdsecLAPI
    CrowdsecLAPI-->>TraefikPlugin: Nothing, all good!
    TraefikPlugin-->>PluginCache: Store the information for this IP for DefaultDecisionSeconds
    destroy PluginCache
    PluginCache-->>TraefikPlugin: Done
    TraefikPlugin->>Webserver: Forwarding this HTTP Request from User
    Webserver->>User: HTTP Response
```

</details>

<details><summary>Mode stream workflow</summary>

> Cache Synchronization every UpdateIntervalSeconds

```mermaid
sequenceDiagram
    participant TraefikPlugin
    participant CrowdsecLAPI
    TraefikPlugin->>CrowdsecLAPI: What are the current decisions
    destroy CrowdsecLAPI
    CrowdsecLAPI->>TraefikPlugin: Here is the list
    create participant PluginCache
    TraefikPlugin-->>PluginCache: Store this list
    destroy PluginCache
    PluginCache-->>TraefikPlugin: Done
```

> A Ban decision exists in cache

```mermaid
sequenceDiagram
    participant User
    participant TraefikPlugin
    User->>TraefikPlugin: Can I access that webpage
    create participant PluginCache
    TraefikPlugin-->>PluginCache: Does the User IP has a crowdsec decision ?
    destroy PluginCache
    PluginCache-->>TraefikPlugin: Yes a ban decision
    destroy TraefikPlugin
    TraefikPlugin->>User: No, HTTP 403
```

> No decision in cache

```mermaid
sequenceDiagram
    participant User
    participant TraefikPlugin
    User->>TraefikPlugin: Can I access that webpage
    create participant PluginCache
    TraefikPlugin-->>PluginCache: Does the User IP has a crowdsec decision ?
    destroy PluginCache
    PluginCache-->>TraefikPlugin: Nothing, all good!
    destroy TraefikPlugin
    TraefikPlugin->>Webserver: Forwarding this HTTP Request from User
    Webserver->>User: HTTP Response
```

</details>

<details><summary>Mode alone Workflow</summary>

> Cache Synchronization every 2 hours to the Crowdsec Central API

```mermaid
sequenceDiagram
    participant TraefikPlugin
    participant CrowdsecCAPI
    TraefikPlugin->>CrowdsecCAPI: What are the current decisions from CAPI
    destroy CrowdsecCAPI
    CrowdsecCAPI->>TraefikPlugin: Here is the list
    create participant PluginCache
    TraefikPlugin-->>PluginCache: Store this list
    destroy PluginCache
    PluginCache-->>TraefikPlugin: Done
```

> A Ban decision exists in cache

```mermaid
sequenceDiagram
    participant User
    participant TraefikPlugin
    User->>TraefikPlugin: Can I access that webpage
    create participant PluginCache
    TraefikPlugin-->>PluginCache: Does the User IP has a crowdsec decision ?
    destroy PluginCache
    PluginCache-->>TraefikPlugin: Yes a ban decision
    destroy TraefikPlugin
    TraefikPlugin->>User: No, HTTP 403
```

> No decision in cache

```mermaid
sequenceDiagram
    participant User
    participant TraefikPlugin
    User->>TraefikPlugin: Can I access that webpage
    create participant PluginCache
    TraefikPlugin-->>PluginCache: Does the User IP has a crowdsec decision ?
    destroy PluginCache
    PluginCache-->>TraefikPlugin: Nothing, all good!
    destroy TraefikPlugin
    TraefikPlugin->>Webserver: Forwarding this HTTP Request from User
    Webserver->>User: HTTP Response
```

</details>

<details><summary>Mode appsec workflow</summary>

> The request is detected as malicious

```mermaid
sequenceDiagram
    participant User
    participant TraefikPlugin
    User->>TraefikPlugin: Can I access that webpage
    create participant CrowdsecAppSec
    TraefikPlugin-->>CrowdsecAppSec: Is this request malicious ?
    destroy CrowdsecAppSec
    CrowdsecAppSec-->>TraefikPlugin: Yes I think so
    destroy TraefikPlugin
    TraefikPlugin->>User: No, HTTP 403
```

> The request is not detected as malicious

```mermaid
sequenceDiagram
    participant User
    participant TraefikPlugin
    User->>TraefikPlugin: Can I access that webpage
    create participant CrowdsecAppSec
    TraefikPlugin-->>CrowdsecAppSec: Is this request malicious ?
    destroy CrowdsecAppSec
    CrowdsecAppSec-->>TraefikPlugin: No I don't think so
    destroy TraefikPlugin
    TraefikPlugin->>Webserver: Forwarding this HTTP Request from User
    Webserver->>User: HTTP Response
```

</details>

<details><summary>Captcha decision workflow</summary>

```mermaid
sequenceDiagram
    participant User
    participant TraefikPlugin
    User->>TraefikPlugin: Can I access that webpage
    create participant PluginCache
    TraefikPlugin-->>PluginCache: Does the User IP has a Crowdsec Decision ?
    PluginCache-->>TraefikPlugin: Yes a Catpcha Decision
    TraefikPlugin->>User: Please complete this captcha
    User->>TraefikPlugin: Fine, done!
    create participant ProviderCaptcha
    TraefikPlugin-->>ProviderCaptcha: Is the validation OK ?
    destroy ProviderCaptcha
    ProviderCaptcha-->>TraefikPlugin: Yes
    TraefikPlugin-->>PluginCache: Set the User IP Clean for captchaGracePeriodSeconds
    destroy PluginCache
    PluginCache-->>TraefikPlugin: Done
    destroy TraefikPlugin
    TraefikPlugin->>Webserver: Forwarding this HTTP Request from User
    Webserver->>User: HTTP Response
```

</details>

## Usage

To get started, use the `docker-compose.yml` file.

You can run it with:

```bash
make run
```

### Note

> [!IMPORTANT]  
> Some of the behaviours and configuration parameters are shared globally across _all_ crowdsec middlewares even if you declare different middlewares with different settings.
>
> **Cache is shared by all services**: This means if an IP is banned, all services which are protected by an instance of the plugin will deny requests from that IP
>
> If you define different caches for different middlewares, only the first one to be instantiated will be bound to the crowdsec stream.
>
> Overall, this middleware is designed in such a way that **only one instance of the plugin is _possible_.** You can have multiple crowdsec middlewares in the same cluster, the key parameters must be aligned (MetricsUpdateIntervalSeconds, CrowdsecMode, CrowdsecLapiOrigins, CrowdsecLapiScenariosContaining, CrowdsecLapiScenariosNotContaining, etc.). The `CrowdsecAppsec*` options are the exception: each middleware uses its own, so a router can use a middleware with `crowdsecAppsecEnabled: false` next to routers that use AppSec.

> [!WARNING]  
> **Appsec maximum body limit is defaulted to 10MB** > _Be careful when you upgrade to >1.4.x_

### Variables

- Enabled
  - bool
  - default: false
  - Enable the plugin
- LogLevel
  - string
  - default: `INFO`, expected values are: `DEBUG`, `INFO`, `WARN`, `ERROR`
  - Log are written to `stdout` / `stderr` or file if LogFilePath is provided
- LogFormat
  - string
  - default: `common`, expected values are: `common`, `json`
  - Log format: `common` for traditional text logs, `json` for structured JSON logs
- LogFilePath
  - string
  - default: ""
  - File Path to write logs, must be writable by Traefik, Log rotation may require a restart of traefik
- MetricsUpdateIntervalSeconds
  - int64
  - default: 600
  - Interval in seconds between metrics updates to Crowdsec
  - If set to zero or less, metrics collection is disabled
- CrowdsecMode
  - string
  - default: `live`, expected values are: `none`, `live`, `stream`, `alone`, `appsec`
- CrowdsecAppsecEnabled
  - bool
  - default: false
  - Enable Crowdsec Appsec Server (WAF).
- CrowdsecAppsecHost
  - string
  - default: "crowdsec:7422"
  - Crowdsec Appsec Server available on which host and port.
- CrowdsecAppsecTlsInsecureVerify
  - bool
  - default: false
  - Disable verification of certificate presented by Appsec
- CrowdsecAppsecTlsCertificateAuthority
  - string
  - default: ""
  - PEM-encoded Certificate Authority used to verify Appsec's server certificate. When empty (and `crowdsecAppsecTlsInsecureVerify` is `false`), the host's system trust store is used.
- CrowdsecAppsecScheme
  - string
  - default: value of `CrowdsecLapiScheme`, expected values are: `http`, `https`
- CrowdsecAppsecPath
  - string
  - default: "/"
  - Crowdsec Appsec Server available on this path. Will be appended to CrowdsecAppsecHost. Need to finish with "/".
- CrowdsecAppsecFailureBlock
  - bool
  - default: true
  - Block request when Crowdsec Appsec Server returns any unexpected [status](https://docs.crowdsec.net/docs/next/appsec/protocol#response-code). These statuses are logged at INFO.
- CrowdsecAppsecUnreachableBlock
  - bool
  - default: true
  - Block request when Crowdsec Appsec Server is unreachable.
  - A status 502, 503 or 504 counts as unreachable.
- CrowdsecAppsecBodyLimit
  - int64
  - default: 10485760 (= 10MB)
  - Transmit only the first number of bytes to Crowdsec Appsec Server. If the body cannot be read while it is buffered (typically the client aborted the upload), the request is answered with `499` when the client is gone or `400` otherwise, and is neither banned nor counted as a blocked request.
- CrowdsecAppsecTimeoutMilliseconds
  - int64
  - default: 0 (= use `HTTPTimeoutSeconds`)
  - Timeout in milliseconds for the whole Appsec call (connecting, sending the body, and waiting while Appsec queues and evaluates the request), independent from `HTTPTimeoutSeconds` which keeps governing the LAPI. A request that exceeds it counts as unreachable: it is blocked with the default `crowdsecAppsecUnreachableBlock: true`, and let through uninspected with `false`. Size it for Appsec under load, not for its usual few milliseconds: with Appsec's default single routine, a few concurrent uploads near `crowdsecAppsecBodyLimit` delay every other request by hundreds of milliseconds.
- CrowdsecAppsecUnreadableBodyBlock
  - bool
  - default: true
  - Behaviour when the request body cannot be buffered for inspection: an HTTP/2 or HTTP/3 `POST`, `PUT`, or `PATCH` request without a `Content-Length` whose `Content-Type` is gRPC or a Connect stream (`application/grpc`, `application/grpc+*`, `application/connect+*`). When `true` the request is blocked outright. When `false` it is forwarded to the Appsec Server with headers only (the body is left to stream through untouched). The `Content-Type` is set by the client, so with `false` any client can skip body inspection this way. Prefer keeping `true` and listing your gRPC services in `CrowdsecAppsecExcludedLocations`, bound to their host.
  - Other HTTP/2 and HTTP/3 `POST`, `PUT`, and `PATCH` bodies without a `Content-Length` (including `application/grpc-web*`) are read up to `CrowdsecAppsecBodyLimit` and inspected like any other body.
  - Not supported:
    - gRPC, unary calls included: blocked with the default `true`. Set this option to `false`, or add the service to `CrowdsecAppsecExcludedLocations`.
    - Any other long-lived request stream: the plugin waits for a body that never ends, and the request fails after Traefik's `readTimeout` (60 seconds by default), whatever this option. Add its location to `CrowdsecAppsecExcludedLocations`.
  - The lua bouncer handles gRPC the same way since crowdsecurity/lua-cs-bouncer#163, but its `APPSEC_DROP_UNREADABLE_BODY` defaults to `false`.
- CrowdsecAppsecExcludedLocations
  - []string
  - default: []
  - Requests to these locations are not sent to the Appsec Server, while LAPI decisions still apply to them. An entry is a path such as `/healthz`, which applies to every host, or a host optionally followed by a path, such as `registry.example.com` for every path on that host, or `registry.example.com/v2/`. Read [AppSec excluded locations](#appsec-excluded-locations) before using it: every entry is a WAF bypass.
- CrowdsecAppsecKey
  - string
  - default: value of `CrowdsecLapiKey`
  - Crowdsec AppSec key for the bouncer.
- CrowdsecLapiScheme
  - string
  - default: `http`, expected values are: `http`, `https`
- CrowdsecLapiHost
  - string
  - default: "crowdsec:8080"
  - Crowdsec LAPI available on which host and port.
- CrowdsecLapiPath
  - string
  - default: "/"
  - Crowdsec LAPI Server available on this path. Will be appended to CrowdsecLapiHost. Need to finish with "/".
- CrowdsecLapiOrigins
  - []string
  - default: []
  - Used in `live`, `none` and `stream` mode. Only the LAPI decisions that come from these origins are applied, for example `CAPI,lists` for the community blocklist and the blocklist subscriptions, or `crowdsec,cscli` for your own scenarios and manual decisions. Empty applies every origin. Not used in `alone` mode.
  - The values are sent as written and LAPI matches them exactly, case included: `CAPI`, not `capi`. A wrong value matches no decision, so the bouncer blocks nothing. The origins CrowdSec defines are `crowdsec`, `cscli`, `cscli-import`, `console`, `lists`, `CAPI` and `remediation_sync` (`pkg/types/constants.go` in the CrowdSec repository).
- CrowdsecLapiScenariosContaining
  - []string
  - default: []
  - Used in `live`, `none` and `stream` mode. Only decisions whose scenario contains one of these words are applied. For example `crowdsecurity/http` applies only the hub scenarios named `crowdsecurity/http-*`. A decision added with `cscli decisions add` takes its `--reason` as scenario, `manual 'ban' from '<machine>'` by default. Not used in `alone` mode.
- CrowdsecLapiScenariosNotContaining
  - []string
  - default: []
  - Used in `live`, `none` and `stream` mode. Decisions whose scenario contains one of these words are not applied, for example `ssh` for SSH brute-force bans. With several filters set, a decision must match all of them. Not used in `alone` mode.
  - Scenario words are matched case-insensitively by LAPI. Blank words are ignored in the three options, as LAPI matches an empty word against every scenario.
  - These three options apply to the whole Traefik instance, not to one middleware: set the same values in every middleware using the plugin, and in every instance that shares a Redis cache, because the decisions are cached per IP. In `stream` mode, the values of the first middleware are used.
  - The query is built once at startup: a change needs a Traefik restart, and with a Redis cache a flush of the cached decisions, as LAPI does not report the decisions of an excluded origin or scenario as deleted.
- CrowdsecLapiKey
  - string
  - default: ""
  - Crowdsec LAPI key for the bouncer.
- CrowdsecLapiTlsInsecureVerify
  - bool
  - default: false
  - Disable verification of certificate presented by Crowdsec LAPI
- CrowdsecLapiTlsCertificateAuthority
  - string
  - default: ""
  - PEM-encoded Certificate Authority used to verify the LAPI's server certificate. When empty (and `crowdsecLapiTlsInsecureVerify` is `false`), the host's system trust store is used.
- CrowdsecLapiTlsCertificateBouncer
  - string
  - default: ""
  - PEM-encoded client Certificate of the Bouncer
- CrowdsecLapiTlsCertificateBouncerKey
  - string
  - default: ""
  - PEM-encoded client private key of the Bouncer
- ClientTrustedIPs
  - string
  - default: []
  - List of client IPs to trust, they will bypass any check from the bouncer or cache (useful for LAN or VPN IP)
- RemediationHeadersCustomName
  - string
  - default: ""
  - Name of the header you want in response when request are handled by plugin (possible value of the header `ban`, `challenge`, `captcha` or `solved-captcha`)
- ForwardedHeadersCustomName
  - string
  - default: "X-Forwarded-For"
  - Name of the header where the real IP of the client should be retrieved
- ForwardedHeadersTrustedIPs
  - []string
  - default: []
  - List of IPs of trusted Proxies that are in front of traefik (ex: Cloudflare)
  - When set, `ForwardedHeadersCustomName` is only read from requests whose peer address is in this list; other requests are checked against their peer address. Every proxy that connects directly to Traefik must be listed.
  - When empty, `ForwardedHeadersCustomName` is read from any peer. Only leave it empty with `X-Forwarded-For` or `X-Real-Ip`, which Traefik's entrypoint [forwarded headers](https://doc.traefik.io/traefik/routing/entrypoints/#forwarded-headers) strip from untrusted peers.
- RedisCacheEnabled
  - bool
  - default: false
  - enable Redis cache instead of in-memory cache
- RedisCacheHost
  - string
  - default: "redis:6379"
  - hostname and port for the Redis write host (primary)
- RedisCacheReadHosts
  - []string
  - default: []
  - List of Redis replica hostnames (host:port) to use for read operations. Reads are distributed round-robin across replicas. Falls back to RedisCacheHost when empty.
  - Note: when set, reads are not retried against RedisCacheHost (the primary) if the replicas are unreachable. With RedisCacheUnreachableBlock at its default (true), a replica outage will therefore block/delay requests even though the primary is healthy.
- RedisCachePassword
  - string
  - default: ""
  - Password for the Redis service
- RedisCacheDatabase
  - string
  - default: ""
  - Database selection for the Redis service
- RedisCacheUnreachableBlock
  - bool
  - default: true
  - Block request when Redis is unreachable (if Redis is unreachable, 1-second delay is added to each request)
- HTTPTimeoutSeconds
  - int64
  - default: 10
  - Default timeout in seconds for contacting Crowdsec LAPI (and Crowdsec Appsec Server unless `CrowdsecAppsecTimeoutMilliseconds` is set)
- UpdateIntervalSeconds
  - int64
  - default: 60
  - Used only in `stream` mode, the interval between requests to fetch blacklisted IPs from LAPI
- UpdateMaxFailure
  - int64
  - default: 0
  - In `stream` and `alone` mode, the maximum number of time we can not reach Crowdsec before blocking traffic (set -1 to never block)
  - In `live` and `none` mode, only `-1` has an effect: a request is let through instead of blocked when Crowdsec cannot be reached. Any other value blocks on the first failure, there is no failure counter on that path.
- StreamStartupBlock
  - bool
  - default: true
  - Used only in `stream` and `alone` mode, controls whether the initial stream update runs synchronously or asynchronously during plugin initialization
  - When `true`, plugin initialization waits for Crowdsec to be ready before serving traffic.
  - **Warning**: When `false`, all requests bypass remediation until the first stream sync completes — banned IPs will be allowed through during this window. Only disable when startup availability is more important than blocking at startup.
- DefaultDecisionSeconds
  - int64
  - default: 60
  - Used only in `live` mode, maximum decision duration
- RemediationStatusCode
  - int
  - default: 403
  - HTTP status code for banned user (not captcha)
  - AppSec bans are answered with the `http_status` of the AppSec response instead, which is 403 unless `user_blocked_http_code` or [SetReturnCode()](https://docs.crowdsec.net/docs/appsec/hooks/#on_match) changes it
- RemediationFallback
  - string
  - default: `ban`, expected values are: `ban`, `captcha`, `ignore`
  - Remediation applied for a LAPI decision whose type is neither `ban` nor `captcha`, such as a custom type set by a CrowdSec profile, and for an AppSec action other than `allow`, `ban`, `captcha` and `challenge`, such as one set by `SetRemediation()` in an AppSec hook.
  - A `captcha` decision or AppSec action is handled the same way when `CaptchaProvider` is not set.
  - `ignore` skips such decisions: they do not block the IP, and in `stream` mode their deletion does not clear another decision on the same IP. `captcha` bans instead when `CaptchaProvider` is not set.
  - In `live` and `none` mode, when an IP has several decisions, a ban wins over a captcha after this fallback is applied. In `stream` mode the cache keeps one remediation per IP, so the last decision received wins.
- CrowdsecCapiMachineId
  - string
  - Used only in `alone` mode, login for Crowdsec CAPI
- CrowdsecCapiPassword
  - string
  - Used only in `alone` mode, password for Crowdsec CAPI
- CrowdsecCapiScenarios
  - []string
  - Used only in `alone` mode, scenarios for Crowdsec CAPI
- CaptchaProvider
  - string
  - Provider to validate the captcha, expected values are: `hcaptcha`, `recaptcha`, `turnstile` or `custom`
  - Also used when AppSec answers with a `captcha` action. Without a provider, those requests are banned.
- CaptchaCustomJsURL
  - string
  - If CaptchaProvider is `custom`, URL used to load the challenge in the HTML (in case of hcaptcha: `https://hcaptcha.com/1/api.js`)
- CaptchaCustomValidateURL
  - string
  - If CaptchaProvider is `custom`, URL used to validate the challenge (in case of hcaptcha: `https://api.hcaptcha.com/siteverify`)
- CaptchaCustomKey
  - string
  - If CaptchaProvider is `custom`, used to set class name of the div used by captcha provider (in case of hcaptcha: `h-captcha`)
- CaptchaCustomResponse
  - string
  - If CaptchaProvider is `custom`, used to set the field in the POST body from the captcha.html to Traefik (in case of hcaptcha: `h-captcha-response`)
- CaptchaSiteKey
  - string
  - Site key for the captcha provider
- CaptchaSecretKey
  - string
  - Site secret key for the captcha provider
- CaptchaGracePeriodSeconds
  - int64
  - default: 1800 (= 30 minutes)
  - Period after validation of a captcha before a new validation is required if Crowdsec decision is still valid
- CaptchaFilePath
  - string
  - default: /captcha.html
  - Path where the captcha template is stored. The Content-Type header is automatically inferred from the file extension.
- BanFilePath
  - string
  - default: ""
  - Path where the ban file is stored (default empty ""=disabled). The Content-Type header is automatically inferred from the file extension.
- TraceHeadersCustomName
  - string
  - default: ""
  - Request Header name whose value to inject in ban HTML response (default empty ""=disabled)

### Configuration

For each plugin, the Traefik static configuration must define the module name (as is usual for Go packages).

The following declaration (given here in YAML) defines a plugin:

> Note that you don't need to copy all those settings but only the ones you want to use.  
> See the examples for advanced usage.

```yaml
# Static configuration

experimental:
  plugins:
    bouncer:
      moduleName: github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin
      version: vX.Y.Z # To update
```

```yaml
# Simplified dynamic configuration

http:
  routers:
    my-router:
      rule: host(`whoami.localhost`)
      service: service-foo
      entryPoints:
        - web
      middlewares:
        - crowdsec

  services:
    service-foo:
      loadBalancer:
        servers:
          - url: http://127.0.0.1:5000

  middlewares:
    crowdsec:
      plugin:
        bouncer:
          enabled: true
          logLevel: DEBUG
          crowdsecMode: live
          crowdsecLapiKey: privateKey-foo
          crowdsecLapiHost: crowdsec:8080
```

```yaml
# Full dynamic configuration

http:
  routers:
    my-router:
      rule: host(`whoami.localhost`)
      service: service-foo
      entryPoints:
        - web
      middlewares:
        - crowdsec

  services:
    service-foo:
      loadBalancer:
        servers:
          - url: http://127.0.0.1:5000

  middlewares:
    crowdsec:
      plugin:
        bouncer:
          enabled: false
          logLevel: DEBUG
          logFormat: common
          LogFilePath: ""
          updateIntervalSeconds: 60
          updateMaxFailure: 0
          streamStartupBlock: true
          defaultDecisionSeconds: 60
          remediationStatusCode: 403
          remediationFallback: ban
          httpTimeoutSeconds: 10
          crowdsecMode: live
          crowdsecAppsecEnabled: false
          crowdsecAppsecScheme: ""
          crowdsecAppsecHost: crowdsec:7422
          crowdsecAppsecPath: "/"
          crowdsecAppsecFailureBlock: true
          crowdsecAppsecUnreachableBlock: true
          crowdsecAppsecTimeoutMilliseconds: 0
          crowdsecAppsecBodyLimit: 10485760
          crowdsecAppsecUnreadableBodyBlock: false
          crowdsecAppsecExcludedLocations:
            - /healthz
            - registry.example.com/v2/
          crowdsecLapiKey: privateKey-foo
          crowdsecLapiScheme: http
          crowdsecLapiHost: crowdsec:8080
          crowdsecLapiPath: "/"
          crowdsecLapiOrigins:
            - crowdsec
            - cscli
          crowdsecLapiScenariosNotContaining:
            - crowdsecurity/http-crawl-non_statics
          crowdsecLapiTLSInsecureVerify: false
          crowdsecCapiMachineId: login
          crowdsecCapiPassword: password
          crowdsecCapiScenarios:
            - crowdsecurity/http-path-traversal-probing
            - crowdsecurity/http-xss-probing
            - crowdsecurity/http-generic-bf
          forwardedHeadersTrustedIPs:
            - 10.0.10.23/32
            - 10.0.20.0/24
          clientTrustedIPs:
            - 192.168.1.0/24
          forwardedHeadersCustomName: X-Custom-Header
          remediationHeadersCustomName: cs-remediation
          redisCacheEnabled: false
          redisCacheHost: "redis-primary:6379"
          redisCacheReadHosts:
            - "redis-replica-1:6379"
            - "redis-replica-2:6379"
          redisCachePassword: password
          redisCacheDatabase: "5"
          redisCacheUnreachableBlock: true
          crowdsecLapiTLSCertificateAuthority: |-
            -----BEGIN CERTIFICATE-----
            MIIEBzCCAu+gAwIBAgICEAAwDQYJKoZIhvcNAQELBQAwgZQxCzAJBgNVBAYTAlVT
            ...
            Q0veeNzBQXg1f/JxfeA39IDIX1kiCf71tGlT
            -----END CERTIFICATE-----
          crowdsecLapiTLSCertificateBouncer: |-
            -----BEGIN CERTIFICATE-----
            MIIEHjCCAwagAwIBAgIUOBTs1eqkaAUcPplztUr2xRapvNAwDQYJKoZIhvcNAQEL
            ...
            RaXAnYYUVRblS1jmePemh388hFxbmrpG2pITx8B5FMULqHoj11o2Rl0gSV6tHIHz
            N2U=
            -----END CERTIFICATE-----
          crowdsecLapiTLSCertificateBouncerKey: |-
            -----BEGIN RSA PRIVATE KEY-----
            MIIEogIBAAKCAQEAtYQnbJqifH+ZymePylDxGGLIuxzcAUU4/ajNj+qRAdI/Ux3d
            ...
            ic5cDRo6/VD3CS3MYzyBcibaGaV34nr0G/pI+KEqkYChzk/PZRA=
            -----END RSA PRIVATE KEY-----
          captchaProvider: hcaptcha
          captchaSiteKey: FIXME
          captchaSecretKey: FIXME
          captchaGracePeriodSeconds: 1800
          captchaHTMLFilePath: /captcha.html
          banHTMLFilePath: /ban.html
          traceHeadersCustomName: X-Request-ID
          metricsUpdateIntervalSeconds: 600
```

#### Fill variable with value of file

`CrowdsecLapiTlsCertificateBouncerKey`, `CrowdsecLapiTlsCertificateBouncer`, `CrowdsecLapiTlsCertificateAuthority`, `CrowdsecAppsecTlsCertificateAuthority`, `CrowdsecCapiMachineId`, `CrowdsecCapiPassword`, `CrowdsecLapiKey`, `CrowdsecAppsecKey`, `CaptchaSiteKey`, `CaptchaSecretKey` and `RedisCachePassword` can be provided with the content as raw or through a file path that Traefik can read.  
The file variable will be used as preference if both content and file are provided for the same variable.

Format is:

- Content: VariableName: XXX
- File : VariableNameFile: /path

#### Authenticate with LAPI

You can authenticate to the LAPI either with LAPIKEY or by using client certificates.  
Please see below for more details on each option.

#### Generate LAPI KEY

You can generate a crowdsec API key for the LAPI.  
You can follow the documentation here: [docs.crowdsec.net/docs/user_guides/lapi_mgmt](https://docs.crowdsec.net/docs/user_guides/lapi_mgmt)

```bash
docker compose -f docker-compose-local.yml up -d crowdsec
docker exec crowdsec cscli bouncers add crowdsecBouncer
```

This LAPI key must be set where is noted FIXME-LAPI-KEY in the docker-compose.yml

```yaml
..
whoami:
  labels:
    - "traefik.http.middlewares.crowdsec.plugin.bouncer.crowdseclapikey=FIXME-LAPI-KEY"
    - "traefik.http.middlewares.crowdsec.plugin.bouncer.crowdseclapischeme=http"
    - "traefik.http.middlewares.crowdsec.plugin.bouncer.crowdseclapihost=crowdsec:8080"
..
crowdsec:
  environment:
    BOUNCER_KEY_TRAEFIK: FIXME-LAPI-KEY
```

Note:

> Crowdsec does not require a specific format for the LAPI key, you may use something like FIXME-LAPI-KEY but that is not recommended for obvious reasons

You can then run all the containers:

```bash
docker compose up -d
```

#### Use certificates to authenticate with CrowdSec

You can follow the example in `examples/tls-auth` to view how to authenticate with client certificates with the LAPI.  
In that case, communications with the LAPI must go through HTTPS.

A script is available to generate certificates in `examples/tls-auth/gencerts.sh` and must be in the same directory as the inputs for the PKI creation.

#### Use HTTPS to communicate with the LAPI

Set `crowdsecLapiScheme` to `https`. The plugin then validates Crowdsec's server certificate. Three options:

- **Publicly trusted certificate** (e.g. Let's Encrypt behind a reverse proxy): leave `crowdsecLapiTLSCertificateAuthority` empty and `crowdsecLapiTLSInsecureVerify` `false`. The plugin falls back to the host's system trust store (the `traefik` image ships `ca-certificates`).
- **Private/self-signed CA**: set `crowdsecLapiTLSCertificateAuthority` (or `…File`) to the PEM-encoded CA that signed Crowdsec's server cert.
- **Skip verification entirely** (not recommended for production): set `crowdsecLapiTLSInsecureVerify` to `true`.

Crowdsec must be listening in HTTPS for this to work.
Please see the [tls-auth example](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/blob/main/examples/tls-auth/README.md) or the official documentation: [docs.crowdsec.net/docs/local_api/tls_auth/](https://docs.crowdsec.net/docs/local_api/tls_auth/)

#### Use HTTPS to communicate with the Appsec

Set `crowdsecAppsecScheme` to `https`. Same three options as for the LAPI, prefixed `crowdsecAppsec…` instead of `crowdsecLapi…`: empty CA + secure verify falls back to the system trust store, a custom CA pins to your private PKI, and `crowdsecAppsecTLSInsecureVerify=true` skips verification altogether.

Currently AppSec does not support mTLS authentication for the AppSec Component.

#### AppSec excluded locations

`crowdsecAppsecExcludedLocations` skips the AppSec query for some requests, for example
large uploads or machine-to-machine APIs where the rules mostly raise false positives:
the body is neither buffered nor sent to AppSec and `crowdsecAppsecUnreadableBodyBlock`
does not apply, while LAPI decisions (ban, captcha) still do. This differs from
`EXCLUDE_LOCATION` in the nginx and HAProxy Lua bouncers, which skips the whole bouncer,
and in `crowdsecMode: appsec` there is no LAPI check, so an excluded request is not
checked at all. For an entry with a path, a request is only excluded when its path can be
read one way only: no percent-encoding, no `.`, `..` or empty segment, no segment made only
of dots, and only ASCII letters, digits and `-._~!$&'()+,=:@/`. So `/healthz/..;/admin`,
`/healthz%2F..%2Fadmin` or `/healthz/%252e%252e/admin` are inspected, not excluded, with
`sanitizePath: false` too.

```yaml
crowdsecAppsecExcludedLocations:
  - /healthz
  - registry.example.com/v2/
```

- `/healthz` matches `/healthz` and everything below it, such as `/healthz/live`, but not
  `/healthzfoo`. An entry ending with `/`, such as `/v2/`, only matches below it.
- An entry without a host applies to every host. An entry that is only a host, such as
  `registry.example.com`, matches every path on that host. The host is compared
  case-insensitively, without a trailing dot. An entry with a port, such as
  `registry.example.com:8000`, only matches requests whose `Host` carries that port; an
  entry without a port matches any port. There are no wildcards or regular expressions.
- The path is case-sensitive, and the query string is ignored.
- The path is the one the middleware receives. A middleware that runs before it, such as
  `stripPrefix`, changes what is matched.
- `/crowdsec-internal/challenge/` is always sent to AppSec, so bot detection keeps working
  on an excluded host.

> [!WARNING]
> Every entry is a WAF bypass for everything below it.
>
> - **The exclusion matches requests, not routers.** Any router that receives a matching
>   host and path skips AppSec, including a catch-all router such as ``PathPrefix(`/`)``
>   or a `HostRegexp` that also answers that host. Entries without a host apply to every
>   router that uses the middleware, so `/v2/` would exclude the `/v2/` API of every
>   application. Prefer the narrowest entries, bound to a host.
> - **AppSec never sees excluded requests**, so neither in-band nor out-of-band rules,
>   nor the scenarios built on AppSec events, can react to them. Scenarios that read
>   Traefik's access logs still see them.
> - Some backends take the path from a request header such as `X-Original-URL` or
>   `X-Rewrite-URL`. Behind such a backend, a request to an excluded path can reach
>   another resource uninspected. AppSec does not route on these headers either, so
>   strip them in front of such a backend whether or not you exclude anything.

#### AppSec bot detection: route `/crowdsec-internal`

When AppSec bot detection is enabled, the challenge page it returns loads its fingerprint
script from `/crowdsec-internal/challenge/fpscanner.js`, an absolute path. Any router
protected by this middleware therefore has to match that prefix as well, otherwise the
script 404s, the proof-of-work never runs, and the client is stuck on the challenge page
with no error anywhere:

```yaml
  - "traefik.http.routers.my-router.rule=PathPrefix(`/my-app`) || PathPrefix(`/crowdsec-internal`)"
```

The backend service never sees these requests: the plugin forwards them to the AppSec
component and returns its response directly, and answers `404` when AppSec does not serve
them (for example when it is unreachable), so the prefix only needs to reach a router
carrying the middleware. Requests from `clientTrustedIps` bypass the plugin, so they are
the only exception.

The proof-of-work result is posted to `/crowdsec-internal/challenge/submit`, and AppSec
has to receive that form in full. Keep `crowdsecAppsecBodyLimit` above `0` and large enough
for it, which the default of 10MB is. With `0` the plugin sends no body to AppSec, and with
a smaller limit the proof is cut short: either way it is rejected and the visitor is
challenged again forever.

CrowdSec documents the same requirement, that the bouncer must forward
`/crowdsec-internal/challenge/*` unchanged: see
[enabling bot detection](https://docs.crowdsec.net/docs/appsec/bot_detection/enable) and the
[challenge protocol](https://docs.crowdsec.net/docs/appsec/bot_detection/challenge_protocol).

See [examples/bot-detection/README.md](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/blob/main/examples/bot-detection/README.md).

#### AppSec bot detection: Content-Security-Policy

The challenge runs an inline script and a blob: worker, so AppSec sends every challenge with a fixed Content-Security-Policy allowing both:

```
default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; worker-src 'self' blob:;
```

If your own policy forbids inline scripts or blob: workers, the challenge can never be solved: blank page, and Refused to
execute inline script / Refused to create a worker in the console.

The plugin replaces any policy already set on the response, as the challenge protocol
(https://docs.crowdsec.net/docs/appsec/bot_detection/challenge_protocol#requirements-for-a-remediation-component)
requires. Traefik's headers middleware does not: it applies its headers when the response is written, after the plugin.
Listed before this one, it therefore overwrites the challenge policy with yours.

Put your Content-Security-Policy in a headers middleware listed after this one. Your other security headers can stay
before it.
The captcha and ban pages get none of your default CSP so rewrite it on your template.

```yaml
  - "traefik.http.routers.my-router.middlewares=security-headers@docker,crowdsec@docker,csp@docker"
  - "traefik.http.middlewares.security-headers.headers.frameDeny=true"
  - "traefik.http.middlewares.csp.headers.contentSecurityPolicy=default-src 'self'"
```

/!\ CrowdSec describes the same conflict, and how to solve it in nginx, in
[enabling bot detection: Content-Security-Policy](https://docs.crowdsec.net/docs/appsec/bot_detection/enable#content-security-policy).

#### Manually add an IP to the blocklist (for testing purposes)

```bash
docker compose up -d crowdsec
docker exec crowdsec cscli decisions add --ip 10.0.0.10 -d 10m # this will be effective 10min
docker exec crowdsec cscli decisions remove --ip 10.0.0.10
docker exec crowdsec cscli decisions add --ip 10.0.0.10 -d 10m -t captcha # this will return a captcha challenge
docker exec crowdsec cscli decisions remove --ip 10.0.0.10 -t captcha
```

### Examples

#### 1. Behind another proxy service (ex: cloudflare) [examples/behind-proxy/README.md](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/blob/main/examples/behind-proxy/README.md)

#### 2. With Redis as an external shared cache [examples/redis-cache/README.md](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/blob/main/examples/redis-cache/README.md)

#### 3. Using Trusted IP (ex: LAN OR VPN) that won't get filtered by crowdsec [examples/trusted-ips/README.md](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/blob/main/examples/trusted-ips/README.md)

#### 4. Using Crowdsec and Traefik installed as binary in a single VM [examples/binary-vm/README.md](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/blob/main/examples/binary-vm/README.md)

#### 5. Using https communication and tls authentication with Crowdsec [examples/tls-auth/README.md](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/blob/main/examples/tls-auth/README.md)

#### 6. Using Crowdsec and Traefik in Kubernetes [examples/kubernetes/README.md](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/blob/main/examples/kubernetes/README.md)

#### 7. Using Traefik in standalone mode without Crowdsec [examples/standalone-mode/README.md](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/blob/main/examples/standalone-mode/README.md)

#### 8. Using Traefik with AppSec feature enabled [examples/appsec-enabled/README.md](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/blob/main/examples/appsec-enabled/README.md)

#### 9. Using Traefik with Captcha remediation feature enabled [examples/captcha/README.md](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/blob/main/examples/captcha/README.md)

#### 10. Using Traefik with Custom Ban HTML Page [examples/custom-ban-page/README.md](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/blob/main/examples/custom-ban-page/README.md)

#### 11. Using Traefik with Custom Captcha Whiketkeeper[examples/custom-captcha/README.md](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/blob/main/examples/custom-captcha/README.md)

#### 12. Using Traefik with AppSec bot detection enabled [examples/bot-detection/README.md](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/blob/main/examples/bot-detection/README.md)

#### 13. Using Crowdsec and Traefik in Nomad [examples/nomad/README.md](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/blob/main/examples/nomad/README.md)

#### 14. Using Traefik in an air-gapped or proxied Kubernetes cluster, with the plugin as an OCI image [examples/kubernetes-oci/README.md](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/blob/main/examples/kubernetes-oci/README.md)

### Local Mode

Traefik also offers a developer mode that can be used for temporary testing of plugins not hosted on GitHub.
To use a plugin in local mode, the Traefik static configuration must define the module name (as is usual for Go packages) and a path to a [Go workspace](https://golang.org/doc/gopath_code.html#Workspaces), which can be the local GOPATH or any directory.

The plugins must be placed in the `./plugins-local` directory,
which should be in the working directory of the process running the Traefik binary.
The source code of the plugin should be organized as follows:

```
./plugins-local/
    └── src
        └── github.com
            └── maxlerebourg
                └── crowdsec-bouncer-traefik-plugin
                    ├── bouncer.go
                    ├── bouncer_test.go
                    ├── go.mod
                    ├── LICENSE
                    ├── Makefile
                    ├── readme.md
                    └── vendor/*
```

For local development, a `docker-compose.local.yml` is provided which reproduces the directory layout needed by Traefik.  
This works once you have generated and filled your _LAPI-KEY_ (crowdsecLapiKey), if not read above for information.

```bash
docker compose -f docker-compose.local.yml up -d
```

Equivalent to

```bash
make run_local
```

Each release is also published as an image, `ghcr.io/maxlerebourg/crowdsec-bouncer-traefik-plugin:<version>`, that only holds the source of the plugin. Mounted at `plugins-local/src/github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin`, it lets Traefik load the plugin in local mode without downloading it from the catalog. The [kubernetes-oci example](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/blob/main/examples/kubernetes-oci/README.md) mounts it as an image volume, for air-gapped and proxied clusters.

The release workflow signs the image with keyless [cosign](https://docs.sigstore.dev/cosign/). To verify it:

```bash
cosign verify ghcr.io/maxlerebourg/crowdsec-bouncer-traefik-plugin:v1.8.3 \
  --certificate-identity-regexp '^https://github\.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/\.github/workflows/release-image\.yml@refs/heads/main$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

### About

[mathieuHa](https://github.com/mathieuHa) and [I](https://github.com/maxlerebourg) have been using Traefik since 2020 at [Primadviz](https://primadviz.com).
We come from a web development and security engineer background and wanted to add the power of a very promising technology (Crowdsec) to the edge router we love.

We initially ran into this project: [github.com/fbonalair/traefik-crowdsec-bouncer](https://github.com/fbonalair/traefik-crowdsec-bouncer)
It was using traefik and forward auth middleware to verify every request.  
They had to go through a webserver which then contacts another webservice (the crowdsec LAPI) to make a decision based on the source IP.  
We initially proposed some improvements by implementing a streaming mode and a local cache.  
With the Traefik hackathon we decided to implement our solution directly as a Traefik plugin which could be found by everyone on [plugins.traefik.io](https://plugins.traefik.io) and be more performant.

The project is maintained by both of us, see [MAINTAINERS.md](MAINTAINERS.md).
