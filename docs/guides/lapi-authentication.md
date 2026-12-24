# Authenticate with the LAPI

The plugin authenticates to the CrowdSec Local API either with an **API key** or with a **TLS client certificate**.

## With an API key

### Create the key

=== "On a running CrowdSec"

    ```bash
    docker exec crowdsec cscli bouncers add traefik-bouncer
    ```

    `cscli` prints the key once. Copy it into `crowdsecLapiKey` (or a file read by `crowdsecLapiKeyFile`).

=== "Registered at CrowdSec startup (Docker)"

    The CrowdSec image registers a bouncer for each `BOUNCER_KEY_<name>` environment variable. Generate a key and give it to both containers:

    ```bash
    openssl rand -hex 32
    ```

    ```yaml title="docker-compose.yml"
    services:
      crowdsec:
        environment:
          BOUNCER_KEY_TRAEFIK: ${BOUNCER_KEY}
      whoami:
        labels:
          - "traefik.http.middlewares.crowdsec.plugin.bouncer.crowdsecLapiKey=${BOUNCER_KEY}"
    ```

=== "Kubernetes (Helm chart)"

    The CrowdSec chart reads `BOUNCER_KEY_<name>` from a secret. Put the same key in a secret for Traefik and mount it as a file:

    ```bash
    BOUNCER_KEY=$(openssl rand -hex 32)
    kubectl -n crowdsec create secret generic crowdsec-keys --from-literal=BOUNCER_KEY_traefik="$BOUNCER_KEY"
    kubectl -n traefik create secret generic crowdsec-bouncer-key --from-literal=BOUNCER_KEY_traefik="$BOUNCER_KEY"
    ```

    See the [Kubernetes deployment](../deployment/kubernetes.md).

CrowdSec does not require any format for the key, but use a long random value. See also CrowdSec's [LAPI management guide](https://docs.crowdsec.net/docs/user_guides/lapi_mgmt).

### Configure the plugin

```yaml
crowdsecLapiScheme: http
crowdsecLapiHost: crowdsec:8080
crowdsecLapiKey: <key>
# or, read from a file:
# crowdsecLapiKeyFile: /run/secrets/crowdsec-bouncer-key
```

AppSec uses the same key unless you set `crowdsecAppsecKey`.

## Over HTTPS

Set `crowdsecLapiScheme: https`; CrowdSec must [listen in HTTPS](https://docs.crowdsec.net/docs/local_api/tls_auth/). The plugin then verifies CrowdSec's server certificate:

| CrowdSec certificate | Plugin settings |
| --- | --- |
| Publicly trusted (Let's Encrypt behind a reverse proxy, ...) | Nothing to set: the system trust store is used (the `traefik` image ships `ca-certificates`) |
| Private or self-signed CA | `crowdsecLapiTlsCertificateAuthority` (PEM) or `crowdsecLapiTlsCertificateAuthorityFile` (path) |
| Skip verification (not for production) | `crowdsecLapiTlsInsecureVerify: true` |

```yaml
crowdsecLapiScheme: https
crowdsecLapiHost: crowdsec:8080
crowdsecLapiKey: <key>
crowdsecLapiTlsCertificateAuthorityFile: /etc/traefik/certs/crowdsecCA.pem
```

## With a client certificate (mTLS)

Instead of a key, the plugin can present a client certificate signed by a CA that CrowdSec trusts. This requires HTTPS.

```yaml
crowdsecLapiScheme: https
crowdsecLapiHost: crowdsec:8080
crowdsecLapiTlsCertificateAuthorityFile: /etc/traefik/certs/ca.pem
crowdsecLapiTlsCertificateBouncerFile: /etc/traefik/certs/bouncer.pem
crowdsecLapiTlsCertificateBouncerKeyFile: /etc/traefik/certs/bouncer-key.pem
```

The [tls-auth example](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/tree/main/examples/tls-auth) runs `/bar`, which authenticates with a **client certificate**. Its commented `whoami-foo` service shows the other variant, an **API key** over HTTPS: to try it, comment out `whoami-bar`, which defines the same middleware, and use the value of `BOUNCER_KEY_TRAEFIK_FOO` as the key.

A sidecar container generates the PKI with [`gencerts.sh`](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/blob/main/examples/tls-auth/gencerts.sh) into a shared volume, then exits. It reads its inputs from `/in`, mounted from [`examples/tls-auth/in/`](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/tree/main/examples/tls-auth/in).

```bash
make run_tlsauth
curl http://localhost:8000/bar
```

!!! note

    Restart Traefik and CrowdSec if the certificates are regenerated after they started.

??? example "examples/tls-auth/docker-compose.yml"

    ```yaml
    --8<-- "examples/tls-auth/docker-compose.yml"
    ```

## AppSec over HTTPS

AppSec has its own set of options, prefixed `crowdsecAppsec…` instead of `crowdsecLapi…`. Set `crowdsecAppsecScheme: https` to use them; it defaults to `crowdsecLapiScheme`.

```yaml
crowdsecAppsecScheme: https
crowdsecAppsecHost: crowdsec:7422
crowdsecAppsecTlsCertificateAuthorityFile: /etc/traefik/certs/ca.pem
```

AppSec does not support mTLS authentication: it always uses a key (`crowdsecAppsecKey`, or the LAPI key).
