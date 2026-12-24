# Trusted IPs

`clientTrustedIps` lists client IPs or ranges that **bypass the plugin entirely**: no decision lookup, no captcha, no AppSec. Use it for your LAN, VPN or monitoring probes, so they are never locked out by a decision.

```yaml
clientTrustedIps:
  - 192.168.1.0/24
  - 10.8.0.0/16
  - 2001:db8::/32
```

With Docker labels, separate entries with commas:

```yaml
- "traefik.http.middlewares.crowdsec.plugin.bouncer.clientTrustedIps=192.168.1.0/24,10.8.0.0/16"
```

!!! warning

    - A trusted client is never inspected by AppSec either.
    - The client IP is resolved first, so behind a proxy [configure the forwarded headers](behind-proxy.md); otherwise the proxy's IP is the one compared to this list.

!!! info "Not to be confused with `forwardedHeadersTrustedIps`"

    `forwardedHeadersTrustedIps` lists the **proxies** whose forwarded header is believed. `clientTrustedIps` lists the **clients** that skip the checks.

## Try it

The [trusted-ips example](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/tree/main/examples/trusted-ips) bans your IP, then trusts it:

1. Ban your IP, and see a `403` on <http://localhost/foo>:

    ```bash
    docker exec crowdsec cscli decisions add --ip 10.0.10.30 -d 10m
    ```

2. Add it to `clientTrustedIps` (replace `10.0.10.30` with your IP or range):

    ```yaml
    - "traefik.http.middlewares.crowdsec.plugin.bouncer.clientTrustedIps=10.0.10.30/32"
    ```

3. The same URL now answers `200`, although the ban is still active.

```bash
make run_trustedips
```

??? example "examples/trusted-ips/docker-compose.yml"

    ```yaml
    --8<-- "examples/trusted-ips/docker-compose.yml"
    ```
