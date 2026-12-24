# Local plugin mode

Traefik can load a plugin from disk instead of downloading it from the catalog. Use it to:

- run Traefik **without internet access** (air-gapped, or behind a proxy Traefik cannot use);
- **pin** the exact source you reviewed;
- **develop** the plugin.

## Layout

Traefik looks for local plugins in `./plugins-local`, relative to its working directory (`/plugins-local` in the official image), laid out like a Go workspace:

```text
./plugins-local/
    └── src
        └── github.com
            └── maxlerebourg
                └── crowdsec-bouncer-traefik-plugin
                    ├── .traefik.yml
                    ├── bouncer.go
                    ├── go.mod
                    ├── pkg/
                    └── vendor/
```

Declare it with `localPlugins` instead of `plugins`:

=== "CLI"

    ```bash
    --experimental.localplugins.bouncer.modulename=github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin
    ```

=== "File"

    ```yaml title="traefik.yml"
    experimental:
      localPlugins:
        bouncer:
          moduleName: github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin
    ```

The middleware configuration does not change.

## With Docker Compose

`docker-compose.local.yml` mounts the repository at the right place:

```yaml
    volumes:
      - ./:/plugins-local/src/github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin
```

```bash
make run_local   # docker compose -f docker-compose.local.yml up -d
```

Set your bouncer key in it first: see [authenticate with the LAPI](../guides/lapi-authentication.md).

## From the OCI image

Each release is also published as `ghcr.io/maxlerebourg/crowdsec-bouncer-traefik-plugin:<version>`, an image that only holds the plugin's source. Mount it at `plugins-local/src/github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin` to load the plugin without any download.

On Kubernetes, mount it as an image volume: see [Kubernetes with the OCI image](kubernetes-oci.md).
