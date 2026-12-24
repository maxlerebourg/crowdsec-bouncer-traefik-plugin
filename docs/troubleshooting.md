# Troubleshooting

## Test with a manual decision

```bash
docker exec crowdsec cscli decisions add --ip 10.0.0.10 -d 10m              # ban for 10 minutes
docker exec crowdsec cscli decisions add --ip 10.0.0.10 -d 10m -t captcha   # captcha instead
docker exec crowdsec cscli decisions list
docker exec crowdsec cscli decisions delete --ip 10.0.0.10
```

Use the IP that Traefik sees for you: with whoami as backend, it is the `X-Real-Ip` line of the answer.

Allow for the cache: up to `updateIntervalSeconds` in `stream` mode, and up to `defaultDecisionSeconds` in `live` mode for an IP already seen.

Set `remediationHeadersCustomName` (for example `cs-remediation`) to see what the plugin did in the response headers: `ban`, `captcha`, `challenge` or `solved-captcha`.

## The plugin does not load

| Symptom | Cause |
| --- | --- |
| `Plugins are disabled because an error has occurred` in Traefik's logs | Traefik could not download the plugin: no internet, or a proxy. Use [local mode](deployment/local-mode.md) or the [OCI image](deployment/kubernetes-oci.md) |
| Middleware missing or in error on the dashboard | Invalid configuration: the error is in Traefik's logs, with the option name |
| Every router using the middleware returns 404 | The middleware failed to start; see above |

## Everything is blocked

| Cause | Check / fix |
| --- | --- |
| Wrong LAPI key | `cscli bouncers list`: is the bouncer there, with a recent *Last API pull*? Logs show `statusCode:403` (at `DEBUG` in `live` mode) |
| LAPI unreachable | Logs show `crowdsecQuery:unreachable` (at `DEBUG` in `live` mode). Check `crowdsecLapiHost` and the network. `updateMaxFailure: -1` lets traffic through while CrowdSec is down |
| AppSec unreachable | `crowdsecAppsecUnreachableBlock: true` (default) blocks. Check `crowdsecAppsecHost` and the AppSec acquisition |
| Redis unreachable | `redisCacheUnreachableBlock: true` (default) blocks |
| Your proxy's IP is banned | Every client gets its ban: configure [forwarded headers](guides/behind-proxy.md) |

## Nothing is blocked

| Cause | Check / fix |
| --- | --- |
| `enabled` is not `true` | Shown on the dashboard |
| The decision is on another IP | Behind a proxy, the plugin sees the proxy's IP: configure [forwarded headers](guides/behind-proxy.md) |
| Client in `clientTrustedIps` | Trusted clients skip all checks |
| The decision is on a range, in `stream` or `alone` mode | Only decisions on a single IP [are applied there](concepts/modes.md#stream): use `live` mode |
| `updateMaxFailure: -1` with a wrong key or an unreachable LAPI | `cscli bouncers list` shows no recent *Last API pull* |
| Captcha shown as 200 | The captcha page answers with status `200`: check the page, or the remediation header |
| CrowdSec does not parse Traefik's logs, so no decision is ever taken | `cscli metrics show acquisition parsers`; access logs enabled and shared with CrowdSec; `crowdsecurity/traefik` collection installed |
| `streamStartupBlock: false` | Requests bypass remediation until the first stream update succeeds |

## Bot detection challenge never completes

See the [three silent failures](guides/bot-detection.md#three-things-that-fail-silently): router not matching `/crowdsec-internal`, `crowdsecAppsecBodyLimit` at `0`, or the bot challenge config not loaded. A [Content-Security-Policy](guides/bot-detection.md#content-security-policy) middleware listed before the bouncer also leaves the page blank.

## Enable debug logs

```yaml
logLevel: DEBUG
```

The plugin then logs each lookup, cache operation and remediation. See [logs and metrics](guides/logs-metrics.md).

## Still stuck?

Search the [issues](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/issues) or open one with your Traefik and plugin versions, the middleware configuration (without keys), and debug logs.
