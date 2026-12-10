# Binaries on a VM

The [`binary-vm` example](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/tree/main/examples/binary-vm) provisions, with Vagrant and libvirt, a VM running Traefik, CrowdSec and whoami as systemd services, without containers. The plugin authenticates to CrowdSec with TLS client certificates generated at provisioning.

## What runs in the VM

| Service | Listens on | Notes |
| --- | --- | --- |
| Traefik (systemd) | `:80` (web), `:8081` (dashboard) | Routes any host and path to whoami through the bouncer |
| CrowdSec | `:8080` (LAPI, HTTPS) | Certificates generated during provisioning |
| whoami (systemd) | `:9000` | The protected backend |

The plugin verifies CrowdSec's server certificate and authenticates with a client certificate. From the VM:

```bash
curl http://localhost:80/test
```

## Requirements (Linux host)

### Vagrant

```bash
curl -fsSL https://apt.releases.hashicorp.com/gpg | sudo tee /usr/share/keyrings/hashicorp-archive-keyring.asc
echo "deb [ signed-by=/usr/share/keyrings/hashicorp-archive-keyring.asc ] https://apt.releases.hashicorp.com $(lsb_release -cs) main" | sudo tee /etc/apt/sources.list.d/hashicorp.list
sudo apt-get update && sudo apt-get install vagrant
```

### libvirt

```bash
sudo apt install -y qemu-kvm virt-manager libvirt-daemon-system virtinst libvirt-clients bridge-utils
sudo systemctl enable --now libvirtd
sudo systemctl start libvirtd
sudo usermod -aG kvm $USER
sudo usermod -aG libvirt $USER
```

### vagrant-libvirt plugin

```bash
vagrant plugin install vagrant-libvirt
```

## Use it

From `examples/binary-vm`:

```bash
sudo vagrant up --provider=libvirt   # create and provision the VM (or: make run_binaryvm)
sudo vagrant ssh                     # open a shell in it
sudo vagrant destroy -f              # delete it
```
