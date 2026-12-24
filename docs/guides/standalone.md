# Standalone mode

With `crowdsecMode: alone`, the plugin works **without any CrowdSec instance**. It logs into the CrowdSec Central API (CAPI) and downloads the community blocklist every 2 hours.

!!! info "What you lose"

    - No local detection: nothing reads your logs, so attacks on your site do not create decisions.
    - No AppSec.
    - Only the community blocklist for the scenarios you declare.

    For anything beyond a blocklist, run CrowdSec and use `stream` mode.

## 1. Create CAPI credentials

Register a machine on the Central API ([documentation](https://docs.crowdsec.net/docs/central_api/intro)):

```bash
LOGIN=$(openssl rand -hex 24)      # machine id: 48 letters and digits
PASSWORD=$(openssl rand -hex 32)
echo "$LOGIN $PASSWORD"
curl -X POST "https://api.crowdsec.net/v2/watchers" \
  -H "accept: application/json" -H "Content-Type: application/json" \
  -d "{ \"password\": \"$PASSWORD\", \"machine_id\": \"$LOGIN\" }"
```

## 2. Configure the middleware

```yaml
crowdsecMode: alone
crowdsecCapiMachineId: <LOGIN>          # or crowdsecCapiMachineIdFile
crowdsecCapiPassword: <PASSWORD>        # or crowdsecCapiPasswordFile
crowdsecCapiScenarios:
  - crowdsecurity/http-path-traversal-probing
  - crowdsecurity/http-xss-probing
  - crowdsecurity/http-generic-bf
```

`crowdsecCapiScenarios` declares the scenarios your machine "subscribes" to; the blocklist content depends on them.

## Try it

```bash
docker compose -f examples/standalone-mode/docker-compose.yml up -d
```

??? example "examples/standalone-mode/docker-compose.yml"

    ```yaml
    --8<-- "examples/standalone-mode/docker-compose.yml"
    ```
