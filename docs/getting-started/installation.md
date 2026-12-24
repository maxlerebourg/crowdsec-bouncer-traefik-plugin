# Installation

Using the plugin takes two steps, as for any Traefik plugin:

1. declare the plugin in the Traefik **static** configuration, so that Traefik downloads and loads it at startup;
2. create a **middleware** from it in the **dynamic** configuration, and attach that middleware to your routers.

## 1. Declare the plugin (static configuration)

Pick the latest version on the [releases page](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/releases) or the [Traefik plugin catalog](https://plugins.traefik.io/plugins/6335346ca4caa9ddeffda116/crowdsec-bouncer-traefik-plugin).

=== "File (YAML)"

    ```yaml title="traefik.yml"
    experimental:
      plugins:
        bouncer:
          moduleName: github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin
          version: vX.Y.Z
    ```

=== "File (TOML)"

    ```toml title="traefik.toml"
    [experimental.plugins.bouncer]
      moduleName = "github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin"
      version = "vX.Y.Z"
    ```

=== "CLI"

    ```bash
    --experimental.plugins.bouncer.modulename=github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin
    --experimental.plugins.bouncer.version=vX.Y.Z
    ```

=== "Helm values"

    ```yaml title="values.yml"
    experimental:
      plugins:
        bouncer:
          moduleName: github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin
          version: vX.Y.Z
    ```

`bouncer` is the name you give to the plugin; it is reused in the middleware definition below.

Traefik downloads the plugin from the catalog when it starts. Without internet access, load it as a [local plugin](../deployment/local-mode.md) instead, for example from the [OCI image](../deployment/kubernetes-oci.md).

!!! warning "Restart Traefik after changing the static configuration"

    Traefik only reads the static configuration at startup.

## 2. Create the middleware (dynamic configuration)

The smallest useful configuration enables the plugin and gives it the LAPI address and key:

```yaml title="dynamic.yml"
http:
  middlewares:
    crowdsec:
      plugin:
        bouncer:
          enabled: true
          crowdsecMode: stream
          crowdsecLapiHost: crowdsec:8080
          crowdsecLapiKey: <bouncer key>
```

[How to create the bouncer key](../guides/lapi-authentication.md){ .md-button }

Then attach the middleware to a router:

```yaml title="dynamic.yml"
http:
  routers:
    my-router:
      rule: Host(`whoami.example.com`)
      service: whoami
      entryPoints:
        - web
      middlewares:
        - crowdsec
```

The same configuration with Docker labels, Kubernetes CRDs and other providers is on the [configuration providers](providers.md) page.

!!! tip "Protect everything at once"

    Instead of attaching the middleware router by router, attach it to an entrypoint:

    ```yaml title="traefik.yml"
    entryPoints:
      websecure:
        address: :443
        http:
          middlewares:
            - crowdsec@file
    ```

## 3. Let CrowdSec read the Traefik logs

The bouncer only enforces decisions. To detect attacks on your services, CrowdSec has to read Traefik's access logs:

1. enable access logs in Traefik and write them where CrowdSec can read them;

    ```yaml title="traefik.yml"
    accessLog:
      filePath: /var/log/traefik/access.log
    ```

2. install the `crowdsecurity/traefik` collection on CrowdSec;

    ```bash
    cscli collections install crowdsecurity/traefik
    ```

3. add an acquisition for the log file.

    ```yaml title="/etc/crowdsec/acquis.yaml"
    filenames:
      - /var/log/traefik/access.log
    labels:
      type: traefik
    ```

## 4. Check it works

- The Traefik dashboard shows the middleware without error, with its settings:

    ![The bouncer middleware in the Traefik dashboard](../assets/images/traefik-dashboard-middleware.png){ loading=lazy }

- CrowdSec lists the bouncer, with a recent last pull:

    ```console
    $ docker exec crowdsec cscli bouncers list
    -------------------------------------------------------------------------------------------------------
     Name     IP Address  Valid  Last API pull         Type                             Version  Auth Type
    -------------------------------------------------------------------------------------------------------
     TRAEFIK  172.18.0.4  ✔️      2026-12-10T19:51:47Z  Crowdsec-Bouncer-Traefik-Plugin  v1.8.4   api-key
    -------------------------------------------------------------------------------------------------------
    ```

- A decision on your IP blocks you: see [Troubleshooting](../troubleshooting.md#test-with-a-manual-decision).

## One middleware, shared settings

!!! important "The plugin behaves as a single instance"

    Some settings and the cache are shared by **all** CrowdSec middlewares, even if you declare several middlewares with different settings.

    - **The cache is shared by all services**: an IP banned for one service is banned for every service protected by the plugin.
    - If different middlewares define different caches, only the first one instantiated is bound to the CrowdSec stream.
    - You can declare several CrowdSec middlewares, but keep their key settings aligned (`crowdsecMode`, `metricsUpdateIntervalSeconds`, `updateIntervalSeconds`, `crowdsecLapiOrigins`, `crowdsecLapiScenarios*`, Redis settings, ...).
    - The running updates keep their first settings: restart Traefik after changing the LAPI address or key, an interval, `updateMaxFailure` or the Redis settings in `stream` mode.
    - The per-request options (`crowdsecAppsec*`, ban page, captcha, trusted IPs, ...) are per middleware. A router can use a middleware with `crowdsecAppsecEnabled: false` next to routers that use AppSec.
