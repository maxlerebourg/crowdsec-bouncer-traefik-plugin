### Kubernetes Example: the plugin as an OCI image, for air-gapped and proxied clusters

By default, Traefik downloads its plugins from the [plugin catalog](https://plugins.traefik.io) when it starts. In a cluster without internet access, or behind a proxy that does not let Traefik reach the catalog, the download fails: Traefik logs `Plugins are disabled because an error has occurred` and starts without any plugin, so the routers that use the bouncer fail.

Each release of the plugin is also published as an OCI image, `ghcr.io/maxlerebourg/crowdsec-bouncer-traefik-plugin:<version>`, that only holds the plugin's source. The nodes pull it like any other image, from your registry or through a registry proxy, and mount it as an [image volume](https://kubernetes.io/docs/concepts/storage/volumes/#image). Traefik then loads the plugin from that volume as a local plugin, without any download.

This example is the [Kubernetes example](../kubernetes/README.md) with another `traefik/values.yml`:

- `experimental.localPlugins` declares the plugin as a local plugin of `type: localPath`, read from the `crowdsec-bouncer-plugin` volume.
- `deployment.additionalVolumes` defines that volume from the plugin image.
- `global.checkNewVersion: false` stops Traefik from checking for new versions online.

Run all the commands from this directory.

#### Requirements

The requirements of the [Kubernetes example](../kubernetes/README.md#requirements), and:

- Kubernetes 1.35 or later, where image volumes are on by default.
- A container runtime that supports image volumes: containerd 2.1 or later, or CRI-O.

#### Verify the image

Keyless signatures are checked against Sigstore, which an air-gapped cluster cannot reach, so verify the image on a machine with internet access, before you copy it. The release workflow signs it with [cosign](https://docs.sigstore.dev/cosign/), and BuildKit attaches an SBOM and the build provenance to it.

```bash
PLUGIN=ghcr.io/maxlerebourg/crowdsec-bouncer-traefik-plugin:v1.8.2
cosign verify "$PLUGIN" \
  --certificate-identity-regexp '^https://github\.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/\.github/workflows/release-image\.yml@refs/heads/main$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
crane digest "$PLUGIN"
```

[crane](https://github.com/google/go-containerregistry/tree/main/cmd/crane) prints the digest of the image you verified. To make sure the nodes mount that exact image, add it to the reference in `traefik/values.yml`: `ghcr.io/maxlerebourg/crowdsec-bouncer-traefik-plugin:v1.8.2@sha256:...`.

#### Make the image available to the nodes

Either copy it into your registry:

```bash
crane copy "$PLUGIN" registry.example.internal/maxlerebourg/crowdsec-bouncer-traefik-plugin:v1.8.2
```

`crane copy` keeps the digest and every platform of the image. Then set `deployment.additionalVolumes[0].image.reference` in `traefik/values.yml` to the copy.

Or let the nodes pull `ghcr.io` through a registry proxy, such as a pull-through cache of Harbor, Nexus or Zot. With containerd, declare the proxy in `/etc/containerd/certs.d/ghcr.io/hosts.toml` on each node, and keep the reference unchanged:

```toml
server = "https://ghcr.io"

[host."https://registry-proxy.example.internal"]
  capabilities = ["pull", "resolve"]
```

containerd only reads these files when its configuration sets the directory, which it does not by default:

```toml
[plugins."io.containerd.cri.v1.images".registry]
  config_path = "/etc/containerd/certs.d"
```

See the [containerd documentation](https://github.com/containerd/containerd/blob/main/docs/hosts.md) for the authentication and TLS options. On k3s and RKE2, declare the proxy as a mirror of `ghcr.io` in `registries.yaml` instead.

The Traefik and CrowdSec images, and the Helm charts, come from the internet too: mirror them the same way, and point the charts to your registry, for instance with `global.imageRegistry` in the Traefik chart. The CrowdSec agent also downloads its collections from the CrowdSec Hub when it starts, which an air-gapped cluster needs to provide another way.

#### Install

Create the cluster, the bouncer key and CrowdSec as in the [Kubernetes example](../kubernetes/README.md#create-the-bouncer-key), then install Traefik with this example's values:

```bash
helm repo add traefik https://traefik.github.io/charts
helm repo update
helm upgrade --install traefik traefik/traefik --version 42.4.3 \
  --namespace traefik --values ./traefik/values.yml
kubectl -n traefik rollout status deployment/traefik
kubectl apply -f ../kubernetes/traefik/plugin.yml
kubectl apply -f ../kubernetes/whoami/
```

Check that Traefik loads the plugin from the image volume:

```bash
kubectl -n traefik exec deployment/traefik -- ls /plugins-local/src/github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin
kubectl -n traefik logs deployment/traefik | grep -i plugin
```

The first command lists the plugin's source, and the logs show `Loading plugins...` and `Plugins loaded.` with no download. Then [test it](../kubernetes/README.md#test-it) as in the Kubernetes example.

#### Update the plugin

Change the version, and the digest if you pinned it, in the image reference, and run `helm upgrade` again. The new reference rolls out new Traefik pods, which mount the new image. A running pod keeps the image it started with.
