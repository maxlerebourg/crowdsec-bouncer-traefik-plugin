---
title: CrowdSec Bouncer Traefik Plugin
hide:
  - navigation
  - toc
---

<div class="cs-hero" markdown>
<div class="cs-hero__text" markdown>

# CrowdSec bouncer for <span class="cs-hero__accent">Traefik</span>

<p class="cs-hero__lead">A Traefik middleware that enforces CrowdSec decisions on every request: ban or challenge malicious IPs, and stop attacks with the AppSec WAF before they reach your services.</p>

<div class="cs-hero__actions" markdown>
[Get started :octicons-arrow-right-24:](getting-started/quick-start.md){ .md-button .md-button--primary }
[Configuration](reference/configuration.md){ .md-button }
</div>

<div class="cs-hero__meta" markdown>
<span>:material-scale-balance: Apache 2.0</span>
<span>:material-check-decagram: Traefik v2 & v3</span>
<span>:material-puzzle: Traefik plugin catalog</span>
</div>

</div>
<div class="cs-hero__image" markdown>
![A browser blocked by the plugin after a CrowdSec ban decision](assets/images/hero.png)
</div>
</div>

## What it does

CrowdSec is an open-source, collaborative IPS. Its agent reads your logs (here, Traefik's access logs), detects attacks such as scans, brute force or path traversal, and takes **decisions** on the offending IPs. Its community blocklist adds IPs reported and validated across the whole CrowdSec network.

The plugin is the **bouncer**: it enforces these decisions inside Traefik.

<div class="grid cards cs-features" markdown>

-   :material-shield-lock:{ .lg .middle } **Block IPs**

    ---

    Requests from an IP with a `ban` decision get a `403` (or your own HTML page).

    [:octicons-arrow-right-24: Remediations](concepts/remediations.md)

-   :material-robot-confused:{ .lg .middle } **Challenge with a captcha**

    ---

    IPs with a `captcha` decision solve an hCaptcha, reCAPTCHA, Turnstile or self-hosted challenge.

    [:octicons-arrow-right-24: Captcha guide](guides/captcha.md)

-   :material-wall-fire:{ .lg .middle } **Web Application Firewall**

    ---

    Forward requests to the CrowdSec AppSec component for virtual patching and ModSecurity-style rules.

    [:octicons-arrow-right-24: AppSec guide](guides/appsec.md)

-   :material-lightning-bolt:{ .lg .middle } **Fast**

    ---

    In `stream` mode decisions are cached in memory (or Redis) and refreshed in the background: no call to CrowdSec on the request path.

    [:octicons-arrow-right-24: Operating modes](concepts/modes.md)

</div>

## How a request flows

```mermaid
flowchart LR
    U([Client]) --> T[Traefik entrypoint]
    T --> P{CrowdSec bouncer<br/>middleware}
    P -- "ban" --> B[403 / ban page]
    P -- "captcha" --> C[Captcha page]
    P -- "AppSec blocks" --> B
    P -- "no decision" --> S[Your service]
    L[(CrowdSec LAPI)] -. decisions .-> P
    A[(CrowdSec AppSec)] <-. request check .-> P
    T -. access logs .-> CS[CrowdSec agent] --> L
```

## Requirements

| Component | Version |
| --- | --- |
| Traefik | v2 or v3. With AppSec, use **v3.7.13+** or **v2.11.57+** |
| CrowdSec | Any version with the LAPI. AppSec needs **1.6.0+**, bot detection **1.8.0+** |
| Plugin | AppSec from **1.2.0**, bot detection from **1.8.0** |

## Where to go next

<div class="grid cards cs-next" markdown>

-   [:material-rocket-launch:{ .lg .middle } __Quick start__](getting-started/quick-start.md)

    New to the plugin? Run the demo stack with Docker Compose and ban your own IP.

-   [:material-tune-variant:{ .lg .middle } __Installation__](getting-started/installation.md)

    Adding it to an existing Traefik? Declare the plugin and create the middleware.

-   [:material-folder-play:{ .lg .middle } __Examples__](examples.md)

    Looking for a ready-made setup? Browse the examples, from Redis to Kubernetes.

</div>
