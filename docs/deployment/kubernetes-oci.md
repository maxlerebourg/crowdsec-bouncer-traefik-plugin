# Kubernetes with the OCI image

By default, Traefik downloads its plugins from the [plugin catalog](https://plugins.traefik.io) when it starts. In a cluster without internet access, or behind a proxy that does not let Traefik reach the catalog, the download fails: Traefik logs `Plugins are disabled because an error has occurred` and starts without any plugin, so the routers that use the bouncer fail.

Each release of the plugin is also published as an OCI image, `ghcr.io/maxlerebourg/crowdsec-bouncer-traefik-plugin:<version>`, that only holds the plugin's source. The nodes pull it like any other image, from your registry or through a registry proxy, and mount it as an [image volume](https://kubernetes.io/docs/concepts/storage/volumes/#image). Traefik then loads the plugin from that volume as a local plugin, without any download.

This example is the [Kubernetes example](kubernetes.md) with another `traefik/values.yml`:

- `experimental.localPlugins` declares the plugin as a local plugin of `type: localPath`, read from the `crowdsec-bouncer-plugin` volume.
- `deployment.additionalVolumes` defines that volume from the plugin image.
- `global.checkNewVersion: false` stops Traefik from checking for new versions online.

Get the files from [`examples/kubernetes-oci`](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/tree/main/examples/kubernetes-oci) and run all the commands from that directory.

## Requirements

The requirements of the [Kubernetes example](kubernetes.md#requirements), and:

- Kubernetes 1.35 or later, where image volumes are on by default.
- A container runtime that supports image volumes: containerd 2.1 or later, or CRI-O.

## Install

Create the cluster, the bouncer key and CrowdSec as in the [Kubernetes example](kubernetes.md#create-the-bouncer-key), then install Traefik with this example's values:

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

The first command lists the plugin's source, and the logs show `Loading plugins...` and `Plugins loaded.` with no download. Then [test it](kubernetes.md#test-it) as in the Kubernetes example.

## Update the plugin

Change the version in the image reference, and run `helm upgrade` again. The new reference rolls out new Traefik pods, which mount the new image. A running pod keeps the image it started with.

## Verify the image signature

The release workflow signs the image with keyless [cosign](https://docs.sigstore.dev/cosign/):

```bash
cosign verify ghcr.io/maxlerebourg/crowdsec-bouncer-traefik-plugin:v1.8.3 \
  --certificate-identity-regexp '^https://github\.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/\.github/workflows/release-image\.yml@refs/heads/main$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## traefik/values.yml

```yaml
--8<-- "examples/kubernetes-oci/traefik/values.yml"
```
