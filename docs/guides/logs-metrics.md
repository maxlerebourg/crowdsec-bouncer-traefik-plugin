# Logs and metrics

## Plugin logs

| Option | Default | Values |
| --- | --- | --- |
| `logLevel` | `INFO` | `DEBUG`, `INFO`, `WARN`, `ERROR` |
| `logFormat` | `common` | `common` (text) or `json` |
| `logFilePath` | empty (stdout) | A file writable by Traefik. Log rotation may need a Traefik restart |

Plugin lines are tagged `component=CrowdsecBouncerTraefikPlugin`. With `logLevel: DEBUG` you see each decision:

```text
level=DEBUG msg="ServeHTTP ip:172.18.0.1 isTrusted:false" component=CrowdsecBouncerTraefikPlugin
level=DEBUG msg="ServeHTTP ip:172.18.0.1 cache:hit isBanned:c|cscli" component=CrowdsecBouncerTraefikPlugin
level=DEBUG msg="handleRemediationServeHTTP ip:172.18.0.1 remediation:c" component=CrowdsecBouncerTraefikPlugin
level=DEBUG msg="captcha:Check ip:172.18.0.1 pass:false" component=CrowdsecBouncerTraefikPlugin
```

Cache values: `t` banned or `c` captcha, followed by the decision origin, and `f` not banned.

!!! warning

    `DEBUG` logs one line per request and per cache operation. Do not leave it on in production.

## Usage metrics in CrowdSec

Every `metricsUpdateIntervalSeconds` (600 s by default), the plugin reports to the LAPI the requests it processed, and the requests it dropped by decision origin, like CrowdSec's own bouncers. Requests blocked by AppSec, or because the LAPI, Redis or AppSec cannot be reached, are not counted as dropped. Set the interval to `0` to disable it; a negative value is rejected and the middleware does not start. Nothing is reported in `appsec` mode, and in `alone` mode the report goes to the Central API.

```bash
docker exec crowdsec cscli metrics show bouncers
```

These metrics also appear in the [CrowdSec Console](https://app.crowdsec.net/) when your instance is enrolled.

## AppSec metrics

```bash
docker exec crowdsec cscli metrics show appsec
```

```text
+-------------------+-----------+---------+---------------+--------------+--------------+
| Appsec Engine     | Processed | Blocked | Ch. Requested | Ch. Accepted | Ch. Rejected |
+-------------------+-----------+---------+---------------+--------------+--------------+
| myAppSecComponent | 7         | 2       | -             | -            | -            |
+-------------------+-----------+---------+---------------+--------------+--------------+
+---------------------------------+-----------+
| Rule ID                         | Triggered |
+---------------------------------+-----------+
| crowdsecurity/vpatch-env-access | 2         |
+---------------------------------+-----------+
```

## Is CrowdSec reading Traefik's logs?

The bouncer only enforces decisions; detection relies on CrowdSec parsing Traefik's access logs:

```bash
docker exec crowdsec cscli metrics show acquisition parsers
```

The `Lines parsed` of your access log file should grow with traffic.
