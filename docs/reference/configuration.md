# Configuration options

All options of the middleware, grouped by topic. Names are case-insensitive. Lists (`[]string`) are YAML lists in files and CRDs, and comma-separated strings in labels.

Every option is optional except `enabled`, `crowdsecLapiKey` (or a client certificate) when the plugin talks to the LAPI, `crowdsecAppsecKey` or `crowdsecLapiKey` when it uses AppSec, and `crowdsecCapiMachineId` and `crowdsecCapiPassword` in `alone` mode.

!!! tip "Secrets"

    Options marked :material-file-key: also accept a `...File` variant that reads the value from a file. See [secrets from files](../guides/secrets-from-files.md).


## General

| Option | Type | Default |
| --- | --- | --- |
| [`enabled`](#enabled) | `bool` | `false` |
| [`crowdsecMode`](#crowdsecmode) | `string` | `live` |
| [`logLevel`](#loglevel) | `string` | `INFO` |
| [`logFormat`](#logformat) | `string` | `common` |
| [`logFilePath`](#logfilepath) | `string` | `""` |
| [`httpTimeoutSeconds`](#httptimeoutseconds) | `int64` | `10` |
| [`metricsUpdateIntervalSeconds`](#metricsupdateintervalseconds) | `int64` | `600` |

### `enabled` { #enabled }

- Enable the plugin

### `crowdsecMode` { #crowdsecmode }

- How decisions are fetched. See [operating modes](../concepts/modes.md)
- Values: `none`, `live`, `stream`, `alone`, `appsec`
- `appsec` still needs `crowdsecAppsecEnabled: true`: without it, every request goes through unchecked.

### `logLevel` { #loglevel }

- Values: `DEBUG`, `INFO`, `WARN`, `ERROR`
- Log are written to `stdout`, or to a file if `logFilePath` is provided

### `logFormat` { #logformat }

- Values: `common`, `json`
- Log format: `common` for traditional text logs, `json` for structured JSON logs

### `logFilePath` { #logfilepath }

- File Path to write logs, must be writable by Traefik, Log rotation may require a restart of traefik

### `httpTimeoutSeconds` { #httptimeoutseconds }

- Default timeout in seconds for contacting Crowdsec LAPI (and Crowdsec Appsec Server unless `crowdsecAppsecTimeoutMilliseconds` is set)
- Must be at least `1`

### `metricsUpdateIntervalSeconds` { #metricsupdateintervalseconds }

- Interval in seconds between metrics updates to Crowdsec
- `0` disables metrics collection. A negative value is rejected and the middleware does not start
- Not sent in `appsec` mode. In `alone` mode, sent to the Central API instead of the LAPI
- Reports the requests processed, and the requests dropped by decision origin, like CrowdSec's own bouncers. Requests blocked by AppSec, or because the LAPI, Redis or AppSec cannot be reached, are not counted as dropped.

## Local API (LAPI)

See also: [Authenticate with the LAPI](../guides/lapi-authentication.md).

| Option | Type | Default |
| --- | --- | --- |
| [`crowdsecLapiScheme`](#crowdseclapischeme) | `string` | `http` |
| [`crowdsecLapiHost`](#crowdseclapihost) | `string` | `"crowdsec:8080"` |
| [`crowdsecLapiPath`](#crowdseclapipath) | `string` | `"/"` |
| [`crowdsecLapiOrigins`](#crowdseclapiorigins) | `[]string` | `[]` |
| [`crowdsecLapiScenariosContaining`](#crowdseclapiscenarioscontaining) | `[]string` | `[]` |
| [`crowdsecLapiScenariosNotContaining`](#crowdseclapiscenariosnotcontaining) | `[]string` | `[]` |
| [`crowdsecLapiKey`](#crowdseclapikey) :material-file-key: | `string` | `""` |
| [`crowdsecLapiTlsInsecureVerify`](#crowdseclapitlsinsecureverify) | `bool` | `false` |
| [`crowdsecLapiTlsCertificateAuthority`](#crowdseclapitlscertificateauthority) :material-file-key: | `string` | `""` |
| [`crowdsecLapiTlsCertificateBouncer`](#crowdseclapitlscertificatebouncer) :material-file-key: | `string` | `""` |
| [`crowdsecLapiTlsCertificateBouncerKey`](#crowdseclapitlscertificatebouncerkey) :material-file-key: | `string` | `""` |

### `crowdsecLapiScheme` { #crowdseclapischeme }

- Values: `http`, `https`

### `crowdsecLapiHost` { #crowdseclapihost }

- Crowdsec LAPI available on which host and port.

### `crowdsecLapiPath` { #crowdseclapipath }

- Crowdsec LAPI Server available on this path. Appended to `crowdsecLapiHost`. Need to finish with "/".

### `crowdsecLapiOrigins` { #crowdseclapiorigins }

- Only apply the LAPI decisions from these origins. LAPI matches them exactly: `crowdsec`, `cscli`, `cscli-import`, `console`, `lists`, `CAPI` or `remediation_sync`.
- Empty applies every origin. Blank words are ignored.

### `crowdsecLapiScenariosContaining` { #crowdseclapiscenarioscontaining }

- Only apply the LAPI decisions whose scenario contains one of these words, for example `crowdsecurity/http`. Case-insensitive.

### `crowdsecLapiScenariosNotContaining` { #crowdseclapiscenariosnotcontaining }

- Do not apply the LAPI decisions whose scenario contains one of these words, for example `ssh`. Case-insensitive.

!!! warning "Decision filters"

    - They need plugin v1.8.6 or later. Older versions ignore them without any error.
    - The three filters are not used in `alone` mode. They apply to the whole Traefik instance: set the same values in every middleware.
    - After a change, restart Traefik, and flush Redis if you use it: decisions already cached apply until they expire.
    - In `stream` mode, LAPI sends only the longest decision per IP and type, and picks it before applying these filters. If that one is filtered out, a shorter decision that matches is not sent and **the IP is not blocked** ([crowdsecurity/crowdsec#3373](https://github.com/crowdsecurity/crowdsec/issues/3373)). `live` and `none` mode are not affected.

### `crowdsecLapiKey` { #crowdseclapikey }

- Crowdsec LAPI key for the bouncer.
- File variant: `crowdsecLapiKeyFile`

### `crowdsecLapiTlsInsecureVerify` { #crowdseclapitlsinsecureverify }

- Disable verification of certificate presented by Crowdsec LAPI

### `crowdsecLapiTlsCertificateAuthority` { #crowdseclapitlscertificateauthority }

- PEM-encoded Certificate Authority used to verify the LAPI's server certificate. When empty (and `crowdsecLapiTlsInsecureVerify` is `false`), the host's system trust store is used.
- File variant: `crowdsecLapiTlsCertificateAuthorityFile`

### `crowdsecLapiTlsCertificateBouncer` { #crowdseclapitlscertificatebouncer }

- PEM-encoded client Certificate of the Bouncer
- File variant: `crowdsecLapiTlsCertificateBouncerFile`

### `crowdsecLapiTlsCertificateBouncerKey` { #crowdseclapitlscertificatebouncerkey }

- PEM-encoded client private key of the Bouncer
- File variant: `crowdsecLapiTlsCertificateBouncerKeyFile`

## Decision updates

See also: [Operating modes](../concepts/modes.md).

| Option | Type | Default |
| --- | --- | --- |
| [`updateIntervalSeconds`](#updateintervalseconds) | `int64` | `60` |
| [`updateMaxFailure`](#updatemaxfailure) | `int64` | `0` |
| [`streamStartupBlock`](#streamstartupblock) | `bool` | `true` |
| [`defaultDecisionSeconds`](#defaultdecisionseconds) | `int64` | `60` |

### `updateIntervalSeconds` { #updateintervalseconds }

- Used only in `stream` mode, the interval between requests to fetch blacklisted IPs from LAPI
- Must be at least `1`

### `updateMaxFailure` { #updatemaxfailure }

- In `stream` and `alone` mode, the number of consecutive failed updates tolerated: traffic is blocked from the next failure on (`0` blocks on the first one, set -1 to never block)
- Must be `-1` or more
- In `live` and `none` mode, only `-1` has an effect: a request is let through instead of blocked when Crowdsec cannot be reached. Any other value blocks on the first failure, there is no failure counter on that path.
- `-1` also lets everything through when the LAPI rejects the key, which `live` and `none` mode only log at `DEBUG`: check the key before you set it.

### `streamStartupBlock` { #streamstartupblock }

- Used only in `stream` and `alone` mode, controls whether the initial stream update runs synchronously or asynchronously during plugin initialization
- When `true`, plugin initialization waits for Crowdsec to be ready before serving traffic.
- **Warning**: When `false`, all requests bypass remediation until the first stream sync completes — banned IPs will be allowed through during this window. If that sync fails, `updateMaxFailure` applies as for any later update. Only disable when startup availability is more important than blocking at startup.
- When `true` and the first sync fails, the plugin still starts, and `updateMaxFailure` decides whether it blocks.
- In `alone` mode, a failed login to the Central API stops the middleware from starting, whatever this option.

### `defaultDecisionSeconds` { #defaultdecisionseconds }

- Used only in `live` mode, maximum decision duration
- Must be at least `1`

## Client IP

See also: [Behind a proxy](../guides/behind-proxy.md), [Trusted IPs](../guides/trusted-ips.md).

| Option | Type | Default |
| --- | --- | --- |
| [`forwardedHeadersCustomName`](#forwardedheaderscustomname) | `string` | `"X-Forwarded-For"` |
| [`forwardedHeadersTrustedIps`](#forwardedheaderstrustedips) | `[]string` | `[]` |
| [`clientTrustedIps`](#clienttrustedips) | `[]string` | `[]` |

### `forwardedHeadersCustomName` { #forwardedheaderscustomname }

- Name of the header where the real IP of the client should be retrieved

### `forwardedHeadersTrustedIps` { #forwardedheaderstrustedips }

- List of IPs of trusted Proxies that are in front of traefik (ex: Cloudflare)
- When set, `forwardedHeadersCustomName` is only read from requests whose peer address is in this list; other requests are checked against their peer address. The header is read from the right, and the first IP not in this list is taken as the client: list every proxy of the chain (CDN, load balancer, ...), not only the one that connects to Traefik.
- When empty, `forwardedHeadersCustomName` is read from any peer. Only leave it empty with `X-Forwarded-For` or `X-Real-Ip`, which Traefik's entrypoint [forwarded headers](https://doc.traefik.io/traefik/routing/entrypoints/#forwarded-headers) strip from untrusted peers.

### `clientTrustedIps` { #clienttrustedips }

- List of client IPs to trust, they will bypass any check from the bouncer or cache (useful for LAN or VPN IP)

## Remediation

See also: [Remediations](../concepts/remediations.md), [Custom ban page](../guides/ban-page.md).

| Option | Type | Default |
| --- | --- | --- |
| [`remediationStatusCode`](#remediationstatuscode) | `int` | `403` |
| [`remediationFallback`](#remediationfallback) | `string` | `ban` |
| [`remediationHeadersCustomName`](#remediationheaderscustomname) | `string` | `""` |
| [`banFilePath`](#banfilepath) | `string` | `""` |
| [`traceHeadersCustomName`](#traceheaderscustomname) | `string` | `""` |

### `remediationStatusCode` { #remediationstatuscode }

- HTTP status code for banned user (not captcha)
- Must be between `100` and `599`
- AppSec bans are answered with the `http_status` of the AppSec response instead, which is 403 unless `user_blocked_http_code` or [SetReturnCode()](https://docs.crowdsec.net/docs/appsec/hooks/#on_match) changes it

### `remediationFallback` { #remediationfallback }

- Values: `ban`, `captcha`, `ignore`
- Remediation applied for a LAPI decision whose type is neither `ban` nor `captcha`, such as a custom type set by a CrowdSec profile, and for an AppSec action other than `allow`, `ban`, `captcha` and `challenge`, such as one set by `SetRemediation()` in an AppSec hook.
- A `captcha` decision or AppSec action is handled the same way when `captchaProvider` is not set.
- `ignore` skips such decisions: they do not block the IP, and in `stream` mode their deletion does not clear another decision on the same IP. `captcha` bans instead when `captchaProvider` is not set.
- In `live` and `none` mode, when an IP has several decisions, a ban wins over a captcha after this fallback is applied. In `stream` mode the cache keeps one remediation per IP, so the last decision received wins.

### `remediationHeadersCustomName` { #remediationheaderscustomname }

- Name of the header you want in response when request are handled by plugin (possible value of the header `ban`, `challenge`, `captcha` or `solved-captcha`)

### `banFilePath` { #banfilepath }

- Path where the ban file is stored (default empty ""=disabled). The Content-Type header is automatically inferred from the file extension.

### `traceHeadersCustomName` { #traceheaderscustomname }

- Request Header name whose value to inject in ban HTML response (default empty ""=disabled)

## Captcha

See also: [Captcha](../guides/captcha.md).

| Option | Type | Default |
| --- | --- | --- |
| [`captchaProvider`](#captchaprovider) | `string` | — |
| [`captchaSiteKey`](#captchasitekey) :material-file-key: | `string` | — |
| [`captchaSecretKey`](#captchasecretkey) :material-file-key: | `string` | — |
| [`captchaGracePeriodSeconds`](#captchagraceperiodseconds) | `int64` | `1800` (= 30 minutes) |
| [`captchaFilePath`](#captchafilepath) | `string` | `/captcha.html` |
| [`captchaCustomJsUrl`](#captchacustomjsurl) | `string` | — |
| [`captchaCustomValidateUrl`](#captchacustomvalidateurl) | `string` | — |
| [`captchaCustomKey`](#captchacustomkey) | `string` | — |
| [`captchaCustomResponse`](#captchacustomresponse) | `string` | — |

### `captchaProvider` { #captchaprovider }

- Provider to validate the captcha, expected values are: `hcaptcha`, `recaptcha`, `turnstile` or `custom`
- Also used when AppSec answers with a `captcha` action. Without a provider, those requests follow `remediationFallback` (`ban` by default).

### `captchaSiteKey` { #captchasitekey }

- Site key for the captcha provider
- File variant: `captchaSiteKeyFile`

### `captchaSecretKey` { #captchasecretkey }

- Site secret key for the captcha provider
- File variant: `captchaSecretKeyFile`

### `captchaGracePeriodSeconds` { #captchagraceperiodseconds }

- Period after validation of a captcha before a new validation is required if Crowdsec decision is still valid
- Must be at least `1`

### `captchaFilePath` { #captchafilepath }

- Path where the captcha template is stored. The Content-Type header is automatically inferred from the file extension.

### `captchaCustomJsUrl` { #captchacustomjsurl }

- Required if `captchaProvider` is `custom`, like the 3 other `captchaCustom*` options
- If `captchaProvider` is `custom`, URL used to load the challenge in the HTML (in case of hcaptcha: `https://hcaptcha.com/1/api.js`)

### `captchaCustomValidateUrl` { #captchacustomvalidateurl }

- If `captchaProvider` is `custom`, URL used to validate the challenge (in case of hcaptcha: `https://api.hcaptcha.com/siteverify`)

### `captchaCustomKey` { #captchacustomkey }

- If `captchaProvider` is `custom`, used to set class name of the div used by captcha provider (in case of hcaptcha: `h-captcha`)

### `captchaCustomResponse` { #captchacustomresponse }

- If `captchaProvider` is `custom`, used to set the field in the POST body from the captcha.html to Traefik (in case of hcaptcha: `h-captcha-response`)

## AppSec

See also: [AppSec](../guides/appsec.md), [Bot detection](../guides/bot-detection.md).

| Option | Type | Default |
| --- | --- | --- |
| [`crowdsecAppsecEnabled`](#crowdsecappsecenabled) | `bool` | `false` |
| [`crowdsecAppsecScheme`](#crowdsecappsecscheme) | `string` | value of `crowdsecLapiScheme` |
| [`crowdsecAppsecHost`](#crowdsecappsechost) | `string` | `"crowdsec:7422"` |
| [`crowdsecAppsecPath`](#crowdsecappsecpath) | `string` | `"/"` |
| [`crowdsecAppsecKey`](#crowdsecappseckey) :material-file-key: | `string` | value of `crowdsecLapiKey` |
| [`crowdsecAppsecTlsInsecureVerify`](#crowdsecappsectlsinsecureverify) | `bool` | `false` |
| [`crowdsecAppsecTlsCertificateAuthority`](#crowdsecappsectlscertificateauthority) :material-file-key: | `string` | `""` |
| [`crowdsecAppsecTlsCertificateBouncer`](#crowdsecappsectlscertificatebouncer) :material-file-key: | `string` | `""` |
| [`crowdsecAppsecTlsCertificateBouncerKey`](#crowdsecappsectlscertificatebouncerkey) :material-file-key: | `string` | `""` |
| [`crowdsecAppsecFailureBlock`](#crowdsecappsecfailureblock) | `bool` | `true` |
| [`crowdsecAppsecUnreachableBlock`](#crowdsecappsecunreachableblock) | `bool` | `true` |
| [`crowdsecAppsecTimeoutMilliseconds`](#crowdsecappsectimeoutmilliseconds) | `int64` | `0` (= `httpTimeoutSeconds`) |
| [`crowdsecAppsecBodyLimit`](#crowdsecappsecbodylimit) | `int64` | `10485760` (= 10MB) |
| [`crowdsecAppsecUnreadableBodyBlock`](#crowdsecappsecunreadablebodyblock) | `bool` | `true` |
| [`crowdsecAppsecExcludedLocations`](#crowdsecappsecexcludedlocations) | `[]string` | `[]` |

### `crowdsecAppsecEnabled` { #crowdsecappsecenabled }

- Enable Crowdsec Appsec Server (WAF).
- Required in `crowdsecMode: appsec` too.

### `crowdsecAppsecScheme` { #crowdsecappsecscheme }

- Values: `http`, `https`
- The `crowdsecAppsecTls*` options are only read when this option is set. When it is empty, AppSec uses the scheme and the `crowdsecLapiTls*` options of the LAPI.

### `crowdsecAppsecHost` { #crowdsecappsechost }

- Crowdsec Appsec Server available on which host and port.

### `crowdsecAppsecPath` { #crowdsecappsecpath }

- Crowdsec Appsec Server available on this path. Appended to `crowdsecAppsecHost`. Must be the same as `path` in the AppSec acquisition, including any trailing "/".

### `crowdsecAppsecKey` { #crowdsecappseckey }

- Crowdsec AppSec key for the bouncer.
- File variant: `crowdsecAppsecKeyFile`

### `crowdsecAppsecTlsInsecureVerify` { #crowdsecappsectlsinsecureverify }

- Disable verification of certificate presented by Appsec

### `crowdsecAppsecTlsCertificateAuthority` { #crowdsecappsectlscertificateauthority }

- PEM-encoded Certificate Authority used to verify Appsec's server certificate. When empty (and `crowdsecAppsecTlsInsecureVerify` is `false`), the host's system trust store is used.
- File variant: `crowdsecAppsecTlsCertificateAuthorityFile`

### `crowdsecAppsecTlsCertificateBouncer` { #crowdsecappsectlscertificatebouncer }

- PEM-encoded client Certificate of the Bouncer, presented to Appsec
- File variant: `crowdsecAppsecTlsCertificateBouncerFile`
- CrowdSec's AppSec component does not check client certificates and always authenticates with a key: only useful behind a proxy that requires mTLS

### `crowdsecAppsecTlsCertificateBouncerKey` { #crowdsecappsectlscertificatebouncerkey }

- PEM-encoded client private key of the Bouncer, presented to Appsec
- File variant: `crowdsecAppsecTlsCertificateBouncerKeyFile`

### `crowdsecAppsecFailureBlock` { #crowdsecappsecfailureblock }

- Block request when Crowdsec Appsec Server returns any unexpected [status](https://docs.crowdsec.net/docs/next/appsec/protocol#response-code). These statuses are logged at INFO.

### `crowdsecAppsecUnreachableBlock` { #crowdsecappsecunreachableblock }

- Block request when Crowdsec Appsec Server is unreachable.
- A status 502, 503 or 504 counts as unreachable.

### `crowdsecAppsecTimeoutMilliseconds` { #crowdsecappsectimeoutmilliseconds }

- Timeout in milliseconds for the whole Appsec call (connecting, sending the body, and waiting while Appsec queues and evaluates the request), independent from `httpTimeoutSeconds` which keeps governing the LAPI. A request that exceeds it counts as unreachable: it is blocked with the default `crowdsecAppsecUnreachableBlock: true`, and let through uninspected with `false`. Size it for Appsec under load, not for its usual few milliseconds: with Appsec's default single routine, a few concurrent uploads near `crowdsecAppsecBodyLimit` delay every other request by hundreds of milliseconds.

### `crowdsecAppsecBodyLimit` { #crowdsecappsecbodylimit }

- Transmit only the first number of bytes to Crowdsec Appsec Server. `0` sends no body at all, which breaks [bot detection](../guides/bot-detection.md). If the body cannot be read while it is buffered (typically the client aborted the upload), the request is answered with `499` when the client is gone or `400` otherwise, and is neither banned nor counted as a blocked request.

### `crowdsecAppsecUnreadableBodyBlock` { #crowdsecappsecunreadablebodyblock }

- Behaviour when the request body cannot be buffered for inspection: an HTTP/2 or HTTP/3 `POST`, `PUT`, or `PATCH` request without a `Content-Length` whose `Content-Type` is gRPC or a Connect stream (`application/grpc`, `application/grpc+*`, `application/connect+*`). When `true` the request is blocked outright. When `false` it is forwarded to the Appsec Server with headers only (the body is left to stream through untouched). The `Content-Type` is set by the client, so with `false` any client can skip body inspection this way. Prefer keeping `true` and listing your gRPC services in `crowdsecAppsecExcludedLocations`, bound to their host.
- Other HTTP/2 and HTTP/3 `POST`, `PUT`, and `PATCH` bodies without a `Content-Length` (including `application/grpc-web*`) are read up to `crowdsecAppsecBodyLimit` and inspected like any other body. With any other method, such a body is not inspected: AppSec only gets the method, URI and headers.
- Not supported:
    - gRPC, unary calls included: blocked with the default `true`. Set this option to `false`, or add the service to `crowdsecAppsecExcludedLocations`.
    - Any other long-lived request stream: the plugin waits for a body that never ends, and the request fails after Traefik's `readTimeout` (60 seconds by default), whatever this option. Add its location to `crowdsecAppsecExcludedLocations`.
- The lua bouncer handles gRPC the same way since crowdsecurity/lua-cs-bouncer#163, but its `APPSEC_DROP_UNREADABLE_BODY` defaults to `false`.

### `crowdsecAppsecExcludedLocations` { #crowdsecappsecexcludedlocations }

- Requests to these locations are not sent to the Appsec Server, while LAPI decisions still apply to them. An entry is a path such as `/healthz`, which applies to every host, or a host optionally followed by a path, such as `registry.example.com` for every path on that host, or `registry.example.com/v2/`. Read [AppSec excluded locations](../guides/appsec.md#excluded-locations) before using it: every entry is a WAF bypass.

## Redis cache

See also: [Redis cache](../guides/redis-cache.md).

| Option | Type | Default |
| --- | --- | --- |
| [`redisCacheEnabled`](#rediscacheenabled) | `bool` | `false` |
| [`redisCacheHost`](#rediscachehost) | `string` | `"redis:6379"` |
| [`redisCacheReadHosts`](#rediscachereadhosts) | `[]string` | `[]` |
| [`redisCachePassword`](#rediscachepassword) :material-file-key: | `string` | `""` |
| [`redisCacheDatabase`](#rediscachedatabase) | `string` | `""` |
| [`redisCacheUnreachableBlock`](#rediscacheunreachableblock) | `bool` | `true` |

### `redisCacheEnabled` { #rediscacheenabled }

- enable Redis cache instead of in-memory cache

### `redisCacheHost` { #rediscachehost }

- hostname and port for the Redis write host (primary)

### `redisCacheReadHosts` { #rediscachereadhosts }

- List of Redis replica hostnames (host:port) to use for read operations. Reads are distributed round-robin across replicas. Falls back to `redisCacheHost` when empty.
- Note: when set, reads are not retried against `redisCacheHost` (the primary) if the replicas are unreachable. With `redisCacheUnreachableBlock` at its default (true), a replica outage will therefore block/delay requests even though the primary is healthy.

### `redisCachePassword` { #rediscachepassword }

- Password for the Redis service
- File variant: `redisCachePasswordFile`

### `redisCacheDatabase` { #rediscachedatabase }

- Database selection for the Redis service

### `redisCacheUnreachableBlock` { #rediscacheunreachableblock }

- Block request when Redis is unreachable (up to 2 seconds are added to each request when its host does not answer)

## Standalone mode (CAPI)

See also: [Standalone mode](../guides/standalone.md).

| Option | Type | Default |
| --- | --- | --- |
| [`crowdsecCapiMachineId`](#crowdseccapimachineid) :material-file-key: | `string` | — |
| [`crowdsecCapiPassword`](#crowdseccapipassword) :material-file-key: | `string` | — |
| [`crowdsecCapiScenarios`](#crowdseccapiscenarios) | `[]string` | — |

### `crowdsecCapiMachineId` { #crowdseccapimachineid }

- Used only in `alone` mode, login for Crowdsec CAPI
- File variant: `crowdsecCapiMachineIdFile`

### `crowdsecCapiPassword` { #crowdseccapipassword }

- Used only in `alone` mode, password for Crowdsec CAPI
- File variant: `crowdsecCapiPasswordFile`

### `crowdsecCapiScenarios` { #crowdseccapiscenarios }

- Used only in `alone` mode, scenarios for Crowdsec CAPI

## Deprecated

| Option | Replaced by |
| --- | --- |
| `banHtmlFilePath` | [`banFilePath`](#banfilepath) |
| `captchaHtmlFilePath` | [`captchaFilePath`](#captchafilepath) |

Remove the old name when you switch: `captchaHtmlFilePath` wins over `captchaFilePath` when both are set.
