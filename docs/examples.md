---
hide:
  - navigation
---

# Examples

Every example lives in the [`examples/`](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/tree/main/examples) directory of the repository and runs with one command from its root.

<div class="grid cards" markdown>

-   :material-wall-fire: **AppSec WAF**

    ---

    Virtual patching blocks `/foo/rpc2` with a `403`.

    `make run_appsec` · [Guide](guides/appsec.md) · [Source](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/tree/main/examples/appsec-enabled)

-   :material-robot-angry: **Bot detection**

    ---

    AppSec challenge page with proof of work, CrowdSec 1.8+.

    `make run_bot_detection` · [Guide](guides/bot-detection.md) · [Source](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/tree/main/examples/bot-detection)

-   :material-checkbox-marked-circle-outline: **Captcha**

    ---

    hCaptcha / reCAPTCHA / Turnstile, with a captcha-then-ban CrowdSec profile.

    `make run_captcha` · [Guide](guides/captcha.md) · [Source](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/tree/main/examples/captcha)

-   :material-puzzle-outline: **Self-hosted captcha**

    ---

    Wicketkeeper through `captchaProvider: custom`.

    `make run_custom_captcha` · [Guide](guides/captcha.md#custom-provider) · [Source](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/tree/main/examples/custom-captcha)

-   :material-file-document-alert-outline: **Custom ban page**

    ---

    An HTML page instead of an empty `403`.

    `make run_custom_ban_page` · [Guide](guides/ban-page.md) · [Source](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/tree/main/examples/custom-ban-page)

-   :material-cloud-outline: **Behind a proxy**

    ---

    A front Traefik simulating Cloudflare, with trusted forwarded headers.

    `make run_behindproxy` · [Guide](guides/behind-proxy.md) · [Source](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/tree/main/examples/behind-proxy)

-   :material-account-check-outline: **Trusted IPs**

    ---

    A banned LAN or VPN IP that still gets through.

    `make run_trustedips` · [Guide](guides/trusted-ips.md) · [Source](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/tree/main/examples/trusted-ips)

-   :material-database-outline: **Redis cache**

    ---

    Decisions shared in Redis, with a password.

    `make run_cacheredis` · [Guide](guides/redis-cache.md) · [Source](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/tree/main/examples/redis-cache)

-   :material-certificate-outline: **TLS authentication**

    ---

    HTTPS to the LAPI, with an API key or a client certificate.

    `make run_tlsauth` · [Guide](guides/lapi-authentication.md) · [Source](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/tree/main/examples/tls-auth)

-   :material-earth: **Standalone mode**

    ---

    The community blocklist without any CrowdSec instance.

    [Guide](guides/standalone.md) · [Source](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/tree/main/examples/standalone-mode)

-   :material-kubernetes: **Kubernetes**

    ---

    Helm charts for Traefik and CrowdSec, with AppSec.

    [Guide](deployment/kubernetes.md) · [Source](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/tree/main/examples/kubernetes)

-   :material-package-variant-closed: **Kubernetes, air-gapped**

    ---

    The plugin mounted from its OCI image.

    [Guide](deployment/kubernetes-oci.md) · [Source](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/tree/main/examples/kubernetes-oci)

-   :material-hexagon-multiple-outline: **Nomad**

    ---

    One job with Traefik, CrowdSec and whoami.

    [Guide](deployment/nomad.md) · [Source](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/tree/main/examples/nomad)

-   :material-server: **Binaries on a VM**

    ---

    systemd services provisioned by Vagrant, mTLS to the LAPI.

    `make run_binaryvm` · [Guide](deployment/binary-vm.md) · [Source](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/tree/main/examples/binary-vm)

</div>
