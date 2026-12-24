# Secrets from files

Labels, Kubernetes CRDs and the Traefik dashboard show the middleware configuration in clear text, keys included:

![The Traefik dashboard shows plugin options, secrets included](../assets/images/traefik-dashboard-middleware.png){ loading=lazy }

Each option below has a `...File` variant that reads the value from a file Traefik can read, such as a Docker or Kubernetes secret. When both are set, the file wins. Surrounding whitespace is trimmed.

| Option | File variant |
| --- | --- |
| `crowdsecLapiKey` | `crowdsecLapiKeyFile` |
| `crowdsecAppsecKey` | `crowdsecAppsecKeyFile` |
| `crowdsecLapiTlsCertificateAuthority` | `crowdsecLapiTlsCertificateAuthorityFile` |
| `crowdsecLapiTlsCertificateBouncer` | `crowdsecLapiTlsCertificateBouncerFile` |
| `crowdsecLapiTlsCertificateBouncerKey` | `crowdsecLapiTlsCertificateBouncerKeyFile` |
| `crowdsecAppsecTlsCertificateAuthority` | `crowdsecAppsecTlsCertificateAuthorityFile` |
| `crowdsecAppsecTlsCertificateBouncer` | `crowdsecAppsecTlsCertificateBouncerFile` |
| `crowdsecAppsecTlsCertificateBouncerKey` | `crowdsecAppsecTlsCertificateBouncerKeyFile` |
| `crowdsecCapiMachineId` | `crowdsecCapiMachineIdFile` |
| `crowdsecCapiPassword` | `crowdsecCapiPasswordFile` |
| `captchaSiteKey` | `captchaSiteKeyFile` |
| `captchaSecretKey` | `captchaSecretKeyFile` |
| `redisCachePassword` | `redisCachePasswordFile` |

=== "Docker Compose secrets"

    ```yaml title="docker-compose.yml"
    services:
      traefik:
        secrets:
          - crowdsec_bouncer_key
      whoami:
        labels:
          - "traefik.http.middlewares.crowdsec.plugin.bouncer.crowdsecLapiKeyFile=/run/secrets/crowdsec_bouncer_key"
    secrets:
      crowdsec_bouncer_key:
        file: ./crowdsec_bouncer_key.txt
    ```

=== "Kubernetes secret"

    ```yaml title="values.yml (Traefik chart)"
    volumes:
      - name: crowdsec-bouncer-key
        mountPath: /etc/traefik/crowdsec
        type: secret
    ```

    ```yaml title="middleware"
    crowdsecLapiKeyFile: /etc/traefik/crowdsec/BOUNCER_KEY_traefik
    ```

=== "Nomad variable"

    ```hcl
    template {
      data        = "{{ with nomadVar \"nomad/jobs/traefik-crowdsec\" }}{{ .bouncer_key }}{{ end }}"
      destination = "secrets/bouncer_key"
    }
    ```

    ```yaml
    crowdsecLapiKeyFile: /secrets/bouncer_key
    ```
