# Configuration providers

The middleware is ordinary Traefik dynamic configuration, so any provider can declare it. The examples below create the same middleware, `crowdsec`, and attach it to a `whoami` router.

Option names are case-insensitive in labels and annotations. The [configuration reference](../reference/configuration.md) lists them all.

=== "File provider"

    ```yaml title="dynamic.yml"
    http:
      routers:
        whoami:
          rule: Host(`whoami.example.com`)
          service: whoami
          middlewares:
            - crowdsec

      services:
        whoami:
          loadBalancer:
            servers:
              - url: http://whoami:80

      middlewares:
        crowdsec:
          plugin:
            bouncer:
              enabled: true
              crowdsecMode: stream
              crowdsecLapiHost: crowdsec:8080
              crowdsecLapiKeyFile: /run/secrets/crowdsec-bouncer-key
    ```

=== "Docker labels"

    ```yaml title="docker-compose.yml"
    services:
      whoami:
        image: traefik/whoami
        labels:
          - "traefik.enable=true"
          - "traefik.http.routers.whoami.rule=Host(`whoami.example.com`)"
          - "traefik.http.routers.whoami.middlewares=crowdsec@docker"
          - "traefik.http.middlewares.crowdsec.plugin.bouncer.enabled=true"
          - "traefik.http.middlewares.crowdsec.plugin.bouncer.crowdsecMode=stream"
          - "traefik.http.middlewares.crowdsec.plugin.bouncer.crowdsecLapiHost=crowdsec:8080"
          - "traefik.http.middlewares.crowdsec.plugin.bouncer.crowdsecLapiKey=${BOUNCER_KEY}"
    ```

    List values are comma-separated:

    ```yaml
          - "traefik.http.middlewares.crowdsec.plugin.bouncer.clientTrustedIps=192.168.1.0/24,10.8.0.0/16"
    ```

=== "Kubernetes CRD"

    ```yaml title="middleware.yml"
    apiVersion: traefik.io/v1alpha1
    kind: Middleware
    metadata:
      name: bouncer
      namespace: traefik
    spec:
      plugin:
        bouncer:
          enabled: true
          crowdsecMode: stream
          crowdsecLapiHost: crowdsec-service.crowdsec.svc.cluster.local:8080
          crowdsecLapiKeyFile: /etc/traefik/crowdsec/BOUNCER_KEY_traefik
    ```

    Attach it to an `Ingress` with an annotation (`<namespace>-<name>@kubernetescrd`):

    ```yaml
    metadata:
      annotations:
        traefik.ingress.kubernetes.io/router.middlewares: traefik-bouncer@kubernetescrd
    ```

    or list it under `middlewares` in an `IngressRoute`. See the [Kubernetes deployment](../deployment/kubernetes.md).

=== "Nomad tags"

    ```hcl
    service {
      name     = "whoami"
      port     = "http"
      provider = "nomad"
      tags = [
        "traefik.enable=true",
        "traefik.http.routers.whoami.middlewares=crowdsec@nomad",
        "traefik.http.middlewares.crowdsec.plugin.bouncer.enabled=true",
        "traefik.http.middlewares.crowdsec.plugin.bouncer.crowdsecMode=stream",
        "traefik.http.middlewares.crowdsec.plugin.bouncer.crowdsecLapiHost=<LAPI address>:8080",
        "traefik.http.middlewares.crowdsec.plugin.bouncer.crowdsecLapiKeyFile=/secrets/bouncer_key",
      ]
    }
    ```

    See the [Nomad deployment](../deployment/nomad.md) for a complete job.

!!! tip "Keep keys out of labels"

    Labels, CRDs and the Traefik dashboard show the configuration in clear text. Use the `...File` variant of secret options, such as `crowdsecLapiKeyFile`, to read them from a mounted file. See [secrets from files](../guides/secrets-from-files.md).

## Multi-line values in labels

PEM certificates can be passed inline. With Docker labels, use a YAML block:

```yaml
    labels:
      - |
        traefik.http.middlewares.crowdsec.plugin.bouncer.crowdsecLapiTlsCertificateAuthority=
        -----BEGIN CERTIFICATE-----
        MIIEBzCCAu+gAwIBAgICEAAwDQYJKoZIhvcNAQELBQAwgZQxCzAJBgNVBAYTAlVT
        ...
        -----END CERTIFICATE-----
```

A file path (`crowdsecLapiTlsCertificateAuthorityFile`) is usually simpler.
