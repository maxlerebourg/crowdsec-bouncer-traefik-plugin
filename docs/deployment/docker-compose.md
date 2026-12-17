# Docker Compose

A complete stack: Traefik with the plugin, CrowdSec reading Traefik's access logs, and a protected `whoami` service. This is the repository's [`docker-compose.yml`](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/blob/main/docker-compose.yml); the [quick start](../getting-started/quick-start.md) walks through it.

```yaml title="docker-compose.yml"
--8<-- "docker-compose.yml"
```

```yaml title="acquis.yaml"
--8<-- "acquis.yaml"
```

Key points:

- **Shared log volume.** Traefik writes `/var/log/traefik/access.log` into the `logs` volume, which CrowdSec mounts read-only.
- **Collections.** `crowdsecurity/traefik` parses the logs; the two `appsec-*` collections provide WAF rules.
- **Bouncer key.** `BOUNCER_KEY_TRAEFIK` registers the key on CrowdSec; the same value goes into `crowdsecLapiKey`.
- **Persistent volumes** for CrowdSec's database and configuration keep decisions and the hub across restarts.
- **The middleware is declared once**, on any container, and used by every router with `crowdsec@docker`.

## Production checklist

- [x] `crowdsecMode: stream` for performance.
- [x] Key read from a file with `crowdsecLapiKeyFile` and a Docker secret: see [secrets from files](../guides/secrets-from-files.md).
- [x] `forwardedHeadersTrustedIps` set if a proxy or CDN is in front: see [behind a proxy](../guides/behind-proxy.md).
- [x] Your own IPs in `clientTrustedIps`: see [trusted IPs](../guides/trusted-ips.md).
- [x] A [ban page](../guides/ban-page.md), so blocked users know what happened.
- [x] Traefik's dashboard (`--api.insecure=true`) not exposed publicly.
- [x] Traefik and CrowdSec image versions pinned.

## All the Compose examples

| Example | Command |
| --- | --- |
| [AppSec](../guides/appsec.md) | `make run_appsec` |
| [Bot detection](../guides/bot-detection.md) | `make run_bot_detection` |
| [Captcha](../guides/captcha.md) | `make run_captcha` |
| [Custom captcha (Wicketkeeper)](../guides/captcha.md#custom-provider) | `make run_custom_captcha` |
| [Custom ban page](../guides/ban-page.md) | `make run_custom_ban_page` |
| [Behind a proxy](../guides/behind-proxy.md) | `make run_behindproxy` |
| [Trusted IPs](../guides/trusted-ips.md) | `make run_trustedips` |
| [Redis cache](../guides/redis-cache.md) | `make run_cacheredis` |
| [TLS authentication](../guides/lapi-authentication.md#with-a-client-certificate-mtls) | `make run_tlsauth` |
| [Standalone mode](../guides/standalone.md) | `docker compose -f examples/standalone-mode/docker-compose.yml up -d` |
| [Local plugin mode](local-mode.md) | `make run_local` |
