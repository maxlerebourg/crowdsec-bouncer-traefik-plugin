# Operating modes

`crowdsecMode` decides how the plugin gets decisions from CrowdSec. It is the main performance and availability trade-off.

| Mode | Where decisions come from | Calls to CrowdSec | Use it when |
| --- | --- | --- | --- |
| `stream` :material-star: | LAPI, pulled in the background | One every `updateIntervalSeconds` (60 s) | **Recommended** for production |
| `live` (default) | LAPI, asked per IP, cached | One per unknown IP every `defaultDecisionSeconds` | Low traffic, or you need new decisions within seconds |
| `none` | LAPI, asked on every request | One per request | Debugging only |
| `alone` | CrowdSec Central API (community blocklist) | One every 2 hours | No CrowdSec instance at all |
| `appsec` | No IP decisions, AppSec only | One AppSec call per request | IP decisions are already enforced elsewhere, such as a firewall bouncer |

AppSec (`crowdsecAppsecEnabled: true`) can be combined with `none`, `live`, `stream` and `alone` (in `alone` mode, with an AppSec component you run yourself and its own `crowdsecAppsecKey`). The `appsec` mode is AppSec alone, and still needs `crowdsecAppsecEnabled: true`: without it, every request goes through unchecked.

## `stream`

The plugin downloads the full decision list from the LAPI at startup, then only the changes every `updateIntervalSeconds`. Requests never wait on the LAPI: every IP not in the cache is allowed.

- **New decisions apply within `updateIntervalSeconds`** (60 seconds by default).
- **Only decisions on a single IP are applied.** Decisions on a range (`cscli decisions add --range`), a country or an AS are skipped, in `alone` mode too, and Traefik's logs show `handleStreamCache:skipped`. `live` and `none` mode do apply range decisions, as the LAPI matches the client IP against them.
- **Startup.** With `streamStartupBlock: true` (default), the plugin waits for the first download before serving traffic. With `false`, it starts at once, and **all requests bypass remediation until the first download completes**. Either way, a failed first download is handled like any failed update below.
- **CrowdSec down.** Once more than `updateMaxFailure` consecutive updates have failed (default `0`, so from the first one), the plugin blocks every request until CrowdSec answers again. Set it to `-1` to keep serving with the last known decisions instead.

=== "Cache Synchronization every UpdateIntervalSeconds"

    ```mermaid
    sequenceDiagram
        participant TraefikPlugin
        participant CrowdsecLAPI
        TraefikPlugin->>CrowdsecLAPI: What are the current decisions
        destroy CrowdsecLAPI
        CrowdsecLAPI->>TraefikPlugin: Here is the list
        create participant PluginCache
        TraefikPlugin-->>PluginCache: Store this list
        destroy PluginCache
        PluginCache-->>TraefikPlugin: Done
    ```

=== "A Ban decision exists in cache"

    ```mermaid
    sequenceDiagram
        participant User
        participant TraefikPlugin
        User->>TraefikPlugin: Can I access that webpage
        create participant PluginCache
        TraefikPlugin-->>PluginCache: Does the User IP has a crowdsec decision ?
        destroy PluginCache
        PluginCache-->>TraefikPlugin: Yes a ban decision
        destroy TraefikPlugin
        TraefikPlugin->>User: No, HTTP 403
    ```

=== "No decision in cache"

    ```mermaid
    sequenceDiagram
        participant User
        participant TraefikPlugin
        User->>TraefikPlugin: Can I access that webpage
        create participant PluginCache
        TraefikPlugin-->>PluginCache: Does the User IP has a crowdsec decision ?
        destroy PluginCache
        PluginCache-->>TraefikPlugin: Nothing, all good!
        destroy TraefikPlugin
        TraefikPlugin->>Webserver: Forwarding this HTTP Request from User
        Webserver->>User: HTTP Response
    ```


```yaml
crowdsecMode: stream
updateIntervalSeconds: 60
updateMaxFailure: 0
streamStartupBlock: true
```

## `live`

On the first request from an IP, the plugin asks the LAPI about it and caches the answer, "banned" or "clean", for at most `defaultDecisionSeconds` (60 seconds by default; a ban is cached for the shorter of that and the decision's own duration).

- A decision taken on an IP already cached as clean applies once its cache entry expires.
- **CrowdSec down.** The request is blocked, unless `updateMaxFailure` is `-1`, which lets it through, also when the LAPI rejects the key.

=== "A Ban decision exists in CrowdsecLAPI but not in cache"

    ```mermaid
    sequenceDiagram
        participant User
        participant TraefikPlugin
        User->>TraefikPlugin: Can I access that webpage
        create participant PluginCache
        TraefikPlugin-->>PluginCache: Does the User IP has a crowdsec decision ?
        PluginCache-->>TraefikPlugin: Nothing, all good!
        create participant CrowdsecLAPI
        TraefikPlugin-->>CrowdsecLAPI: Does the User IP has a crowdsec decision ?
        destroy CrowdsecLAPI
        CrowdsecLAPI-->>TraefikPlugin: Yes a ban Decision
        TraefikPlugin-->>PluginCache: Store the information for this IP for DefaultDecisionSeconds
        destroy PluginCache
        PluginCache-->>TraefikPlugin: Done
        TraefikPlugin->>User: No, HTTP 403
    ```

=== "No decision in cache"

    ```mermaid
    sequenceDiagram
        participant User
        participant TraefikPlugin
        User->>TraefikPlugin: Can I access that webpage
        create participant PluginCache
        TraefikPlugin-->>PluginCache: Does the User IP has a crowdsec decision ?
        PluginCache-->>TraefikPlugin: Nothing, all good!
        create participant CrowdsecLAPI
        TraefikPlugin-->>CrowdsecLAPI: Does the User IP has a crowdsec decision ?
        destroy CrowdsecLAPI
        CrowdsecLAPI-->>TraefikPlugin: Nothing, all good!
        TraefikPlugin-->>PluginCache: Store the information for this IP for DefaultDecisionSeconds
        destroy PluginCache
        PluginCache-->>TraefikPlugin: Done
        TraefikPlugin->>Webserver: Forwarding this HTTP Request from User
        Webserver->>User: HTTP Response
    ```


## `none`

Like `live` without a cache: every request waits on a LAPI call. Use it to debug decisions, not in production.

=== "A Ban decision exists in CrowdsecLAPI"

    ```mermaid
    sequenceDiagram
        participant User
        participant TraefikPlugin
        User->>TraefikPlugin: Can I access that webpage
        create participant CrowdsecLAPI
        TraefikPlugin-->>CrowdsecLAPI: Does the User IP has a Crowdsec Decision ?
        destroy CrowdsecLAPI
        CrowdsecLAPI-->>TraefikPlugin: Yes a ban Decision
        TraefikPlugin->>User: No, HTTP 403
    ```

=== "No decision in CrowdsecLAPI"

    ```mermaid
    sequenceDiagram
        participant User
        participant TraefikPlugin
        User->>TraefikPlugin: Can I access that webpage
        create participant CrowdsecLAPI
        TraefikPlugin-->>CrowdsecLAPI: Does the User IP has a crowdsec decision ?
        destroy CrowdsecLAPI
        CrowdsecLAPI-->>TraefikPlugin: Nothing, all good!
        destroy TraefikPlugin
        TraefikPlugin->>Webserver: Forwarding this HTTP Request from User
        Webserver->>User: HTTP Response
    ```


## `alone`

Standalone mode, without any CrowdSec service. The plugin logs into the CrowdSec **Central API** with its own credentials and downloads the community blocklist every 2 hours. It does not include any local decision, and AppSec is not available unless you run an AppSec component.

The login always runs when Traefik starts: if it fails, the middleware does not start and its routers answer `404`, whatever `streamStartupBlock` and `updateMaxFailure` say.

See the [standalone guide](../guides/standalone.md).

=== "Cache Synchronization every 2 hours to the Crowdsec Central API"

    ```mermaid
    sequenceDiagram
        participant TraefikPlugin
        participant CrowdsecCAPI
        TraefikPlugin->>CrowdsecCAPI: What are the current decisions from CAPI
        destroy CrowdsecCAPI
        CrowdsecCAPI->>TraefikPlugin: Here is the list
        create participant PluginCache
        TraefikPlugin-->>PluginCache: Store this list
        destroy PluginCache
        PluginCache-->>TraefikPlugin: Done
    ```

=== "A Ban decision exists in cache"

    ```mermaid
    sequenceDiagram
        participant User
        participant TraefikPlugin
        User->>TraefikPlugin: Can I access that webpage
        create participant PluginCache
        TraefikPlugin-->>PluginCache: Does the User IP has a crowdsec decision ?
        destroy PluginCache
        PluginCache-->>TraefikPlugin: Yes a ban decision
        destroy TraefikPlugin
        TraefikPlugin->>User: No, HTTP 403
    ```

=== "No decision in cache"

    ```mermaid
    sequenceDiagram
        participant User
        participant TraefikPlugin
        User->>TraefikPlugin: Can I access that webpage
        create participant PluginCache
        TraefikPlugin-->>PluginCache: Does the User IP has a crowdsec decision ?
        destroy PluginCache
        PluginCache-->>TraefikPlugin: Nothing, all good!
        destroy TraefikPlugin
        TraefikPlugin->>Webserver: Forwarding this HTTP Request from User
        Webserver->>User: HTTP Response
    ```


## `appsec`

The plugin does no IP check at all and only sends requests to the AppSec component. Set `crowdsecAppsecEnabled: true` as well, otherwise nothing is checked, and `crowdsecAppsecKey` (or `crowdsecLapiKey`): AppSec rejects requests without a key, and the plugin then blocks everything. Use it when IP decisions are already applied upstream, for example by the CrowdSec firewall bouncer.

=== "The request is detected as malicious"

    ```mermaid
    sequenceDiagram
        participant User
        participant TraefikPlugin
        User->>TraefikPlugin: Can I access that webpage
        create participant CrowdsecAppSec
        TraefikPlugin-->>CrowdsecAppSec: Is this request malicious ?
        destroy CrowdsecAppSec
        CrowdsecAppSec-->>TraefikPlugin: Yes I think so
        destroy TraefikPlugin
        TraefikPlugin->>User: No, HTTP 403
    ```

=== "The request is not detected as malicious"

    ```mermaid
    sequenceDiagram
        participant User
        participant TraefikPlugin
        User->>TraefikPlugin: Can I access that webpage
        create participant CrowdsecAppSec
        TraefikPlugin-->>CrowdsecAppSec: Is this request malicious ?
        destroy CrowdsecAppSec
        CrowdsecAppSec-->>TraefikPlugin: No I don't think so
        destroy TraefikPlugin
        TraefikPlugin->>Webserver: Forwarding this HTTP Request from User
        Webserver->>User: HTTP Response
    ```
