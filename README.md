![GitHub](https://img.shields.io/github/license/maxlerebourg/crowdsec-bouncer-traefik-plugin)
![GitHub go.mod Go version](https://img.shields.io/github/go-mod/go-version/maxlerebourg/crowdsec-bouncer-traefik-plugin)
![GitHub tag (latest SemVer)](https://img.shields.io/github/v/tag/maxlerebourg/crowdsec-bouncer-traefik-plugin)
[![Build Status](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/actions/workflows/go-cross.yml/badge.svg)](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/actions)
[![Go Report Card](https://goreportcard.com/badge/github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin)](https://goreportcard.com/badge/github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin)

# Crowdsec Bouncer Traefik plugin

A Traefik middleware that enforces [CrowdSec](https://www.crowdsec.net/) decisions on every request: it bans or challenges malicious IPs, and can stop attacks with the CrowdSec AppSec WAF before they reach your services.

> 📖 **Documentation**: [maxlerebourg.github.io/crowdsec-bouncer-traefik-plugin](https://maxlerebourg.github.io/crowdsec-bouncer-traefik-plugin/) has the guides, the examples and every configuration option.

<picture>
  <source media="(max-width: 600px)" srcset="https://raw.githubusercontent.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/main/docs/assets/images/request-flow-portrait.svg">
  <img alt="Animation: a request without a decision reaches the service, a banned IP gets a 403, an IP with a captcha decision gets the captcha page, and AppSec blocks an attack" src="https://raw.githubusercontent.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/main/docs/assets/images/request-flow.svg">
</picture>

## Features

- **Ban**: requests from an IP with a `ban` decision get a `403`, or your own [ban page](https://maxlerebourg.github.io/crowdsec-bouncer-traefik-plugin/guides/ban-page/).
- **Captcha**: IPs with a `captcha` decision solve an hCaptcha, reCAPTCHA, Turnstile or [custom](https://maxlerebourg.github.io/crowdsec-bouncer-traefik-plugin/guides/captcha/) challenge.
- **AppSec (WAF)**: requests are checked by the CrowdSec [AppSec component](https://maxlerebourg.github.io/crowdsec-bouncer-traefik-plugin/guides/appsec/) for virtual patching and ModSecurity rules, with optional [bot detection](https://maxlerebourg.github.io/crowdsec-bouncer-traefik-plugin/guides/bot-detection/).
- **Fast**: in `stream` mode, decisions are cached in memory or in [Redis](https://maxlerebourg.github.io/crowdsec-bouncer-traefik-plugin/guides/redis-cache/) and refreshed in the background.
- **Real client IP** [behind a proxy or CDN](https://maxlerebourg.github.io/crowdsec-bouncer-traefik-plugin/guides/behind-proxy/), and [trusted IPs](https://maxlerebourg.github.io/crowdsec-bouncer-traefik-plugin/guides/trusted-ips/) that are never filtered.

## Requirements

| Component | Version |
| --- | --- |
| Traefik | v2 or v3. With AppSec, use **v3.7.13+** or **v2.11.57+** |
| CrowdSec | Any version with the LAPI. AppSec needs **1.6.0+**, bot detection **1.8.0+** |
| Plugin | AppSec from **1.2.0**, bot detection from **1.8.0** |

## Quick start

Generate a bouncer key on CrowdSec:

```bash
docker exec crowdsec cscli bouncers add crowdsecBouncer
```

Declare the plugin in the Traefik static configuration:

```yaml
experimental:
  plugins:
    bouncer:
      moduleName: github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin
      version: vX.Y.Z # To update
```

Add the middleware to your routers in the dynamic configuration:

```yaml
http:
  middlewares:
    crowdsec:
      plugin:
        bouncer:
          enabled: true
          crowdsecMode: stream
          crowdsecLapiKey: privateKey-foo
          crowdsecLapiHost: crowdsec:8080
```

To try it end to end, `make run` starts the repository's `docker-compose.yml`: follow the [quick start](https://maxlerebourg.github.io/crowdsec-bouncer-traefik-plugin/getting-started/quick-start/) to ban yourself and see the `403`.

The same middleware for the Docker, Kubernetes and Nomad providers is in [configuration providers](https://maxlerebourg.github.io/crowdsec-bouncer-traefik-plugin/getting-started/providers/).

## Operating modes

| `crowdsecMode` | How decisions are fetched |
| --- | --- |
| `live` (default) | Asks the LAPI on the first request of an IP, then caches the answer |
| `stream` (recommended) | Pulls all decisions every `updateIntervalSeconds` into the cache: no call to the LAPI on the request path |
| `none` | Asks the LAPI on every request, without cache |
| `alone` | Pulls the community blocklist from the Central API, without a local CrowdSec |
| `appsec` | Only checks requests with AppSec, without LAPI decisions |

Diagrams and failure behaviour for each mode: [operating modes](https://maxlerebourg.github.io/crowdsec-bouncer-traefik-plugin/concepts/modes/).

## Documentation

- [Installation](https://maxlerebourg.github.io/crowdsec-bouncer-traefik-plugin/getting-started/installation/): plugin catalog, local plugin mode, OCI image, and how several middlewares share one cache.
- [Guides](https://maxlerebourg.github.io/crowdsec-bouncer-traefik-plugin/guides/lapi-authentication/): LAPI keys and TLS, proxies, Redis, captcha, ban page, AppSec, standalone mode, secrets from files, logs and metrics.
- [Deployment](https://maxlerebourg.github.io/crowdsec-bouncer-traefik-plugin/deployment/docker-compose/): Docker Compose, Kubernetes, Nomad, binaries on a VM.
- [Configuration options](https://maxlerebourg.github.io/crowdsec-bouncer-traefik-plugin/reference/configuration/) and the [full example](https://maxlerebourg.github.io/crowdsec-bouncer-traefik-plugin/reference/full-example/).
- [Examples](https://maxlerebourg.github.io/crowdsec-bouncer-traefik-plugin/examples/): ready-to-run setups from the [`examples/`](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/tree/main/examples) directory.
- [Troubleshooting](https://maxlerebourg.github.io/crowdsec-bouncer-traefik-plugin/troubleshooting/).
- For AI assistants: [llms.txt](https://maxlerebourg.github.io/crowdsec-bouncer-traefik-plugin/llms.txt) lists every page with a summary.

## About

[mathieuHa](https://github.com/mathieuHa) and [maxlerebourg](https://github.com/maxlerebourg) built this plugin at the Traefik hackathon, to run the CrowdSec bouncer inside Traefik instead of behind forward auth. It is maintained by both of them, see [MAINTAINERS.md](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/blob/main/MAINTAINERS.md).

Contributions are welcome: see the [contributing guide](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/blob/main/CONTRIBUTING.md) and the [security policy](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/blob/main/SECURITY.md). Licensed under [Apache 2.0](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/blob/main/LICENSE).
