# Behind a proxy or CDN

When Traefik sits behind another proxy (Cloudflare, a load balancer, another Traefik), every request reaches Traefik from the proxy's IP. The plugin must read the real client IP from a header set by that proxy, or it would ban (or let through) the proxy itself.

```mermaid
flowchart LR
    C([Client<br/>203.0.113.7]) e1@--> P[Proxy / CDN<br/>172.21.0.5]
    P e2@-- "X-Forwarded-For: 203.0.113.7" --> T[Traefik + bouncer]
    T e3@--> S[Service]
    e1@{ animation: fast }
    e2@{ animation: fast }
    e3@{ animation: fast }
```

## Configure the plugin

```yaml
forwardedHeadersTrustedIps:
  - 172.21.0.5          # your proxy, or its ranges
forwardedHeadersCustomName: X-Forwarded-For   # default
```

- When `forwardedHeadersTrustedIps` is set, the header is **only read from requests whose peer address is in the list**. Other requests are checked against their peer address, so a client that reaches Traefik directly cannot spoof its IP. The header is read from the right and the first IP not in the list is taken as the client, so list every proxy of the chain (CDN, load balancer, ...), not only the one that connects to Traefik.
- When it is empty, the header is read from any peer. Only leave it empty with `X-Forwarded-For` or `X-Real-Ip`, which Traefik's entrypoint [forwarded headers](https://doc.traefik.io/traefik/routing/entrypoints/#forwarded-headers) remove from untrusted peers.

## Configure Traefik too

Tell the entrypoint to trust the same proxy, so that Traefik keeps its `X-Forwarded-*` headers (and its access logs, which CrowdSec reads, show the real client IP):

=== "CLI"

    ```bash
    --entrypoints.web.forwardedheaders.trustedips=172.21.0.5
    ```

=== "File"

    ```yaml title="traefik.yml"
    entryPoints:
      web:
        address: :80
        forwardedHeaders:
          trustedIPs:
            - 172.21.0.5
    ```

## Cloudflare

Cloudflare sends the client IP in `CF-Connecting-IP`, and connects from [published ranges](https://www.cloudflare.com/ips/):

```yaml
forwardedHeadersCustomName: CF-Connecting-IP
forwardedHeadersTrustedIps:
  - 173.245.48.0/20
  - 103.21.244.0/22
  # ... every range of https://www.cloudflare.com/ips-v4 and ips-v6
```

## Try it

The [behind-proxy example](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/tree/main/examples/behind-proxy) puts a second Traefik, named `cloudflare`, in front of the one running the plugin. Start it, then open <http://localhost/foo>:

```bash
make run_behindproxy
```

??? example "examples/behind-proxy/docker-compose.yml"

    ```yaml
    --8<-- "examples/behind-proxy/docker-compose.yml"
    ```

??? example "examples/behind-proxy/cloudflare-example.yaml: routes of the front proxy"

    ```yaml
    --8<-- "examples/behind-proxy/cloudflare-example.yaml"
    ```

!!! tip "Kubernetes"

    With a `LoadBalancer` service, set `externalTrafficPolicy: Local` on Traefik's service. With the default `Cluster` policy, nodes rewrite the source address and every request seems to come from a node.
