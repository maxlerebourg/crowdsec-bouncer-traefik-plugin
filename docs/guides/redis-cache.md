# Redis cache

By default the plugin keeps decisions in Traefik's memory. Store them in Redis instead to:

- share one cache between several Traefik instances (one stream pull serves them all);
- keep the cache across Traefik restarts;
- scale reads with Redis replicas.

```yaml
redisCacheEnabled: true
redisCacheHost: redis:6379
redisCachePassword: <password>        # or redisCachePasswordFile
redisCacheDatabase: "5"               # optional
redisCacheUnreachableBlock: true      # default
```

## Read replicas

```yaml
redisCacheHost: redis-primary:6379
redisCacheReadHosts:
  - redis-replica-1:6379
  - redis-replica-2:6379
```

Writes go to `redisCacheHost`; reads are spread round-robin across `redisCacheReadHosts`.

!!! warning "No fallback to the primary"

    When `redisCacheReadHosts` is set, reads are not retried on the primary if the replicas are unreachable. With `redisCacheUnreachableBlock: true`, a replica outage blocks or delays requests even though the primary is healthy.

## When Redis is down

| `redisCacheUnreachableBlock` | Effect |
| --- | --- |
| `true` (default) | Requests are blocked |
| `false` | Requests go through without an IP check (AppSec still applies) |

Each request also waits up to 2 seconds when the Redis host does not answer; a refused connection fails at once. A missing or wrong password does not count as unreachable: requests are blocked or hang, whatever this option.

## Try it

The [redis-cache example](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/tree/main/examples/redis-cache) runs a Redis with a password next to Traefik:

```bash
make run_cacheredis
```

??? example "examples/redis-cache/docker-compose.yml"

    ```yaml
    --8<-- "examples/redis-cache/docker-compose.yml"
    ```
