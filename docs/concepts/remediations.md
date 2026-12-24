# Remediations

A **remediation** is what the plugin does to a request it does not let through. CrowdSec decisions come with a type, and the plugin supports two of them, `ban` and `captcha`. AppSec adds a third answer, the bot detection `challenge`.

| Remediation | Source | What the client gets |
| --- | --- | --- |
| `ban` | LAPI decision, AppSec block | `remediationStatusCode` (`403`; for AppSec, its own status), empty or your [ban page](../guides/ban-page.md) |
| `captcha` | LAPI decision, AppSec `captcha` action | The [captcha page](../guides/captcha.md); once solved, access for `captchaGracePeriodSeconds` |
| `challenge` | AppSec bot detection | The challenge page served by AppSec, relayed as is. See [bot detection](../guides/bot-detection.md) |

<div class="grid" markdown>

<iframe class="cs-ban-page" src="../assets/ban.html" title="Ban page" loading="lazy"></iframe>

![Captcha page](../assets/images/captcha-page.png){ width="560" loading=lazy }

</div>

## Ban

The request is answered with `remediationStatusCode` (default `403`). Browsers show an empty `403` as a blank page, which users may take for a server error: set [`banFilePath`](../guides/ban-page.md) to return an HTML page instead.

AppSec bans are answered with the `http_status` of the AppSec response instead, which is `403` unless `user_blocked_http_code` or [`SetReturnCode()`](https://docs.crowdsec.net/docs/appsec/hooks/#on_match) changes it.

## Captcha

Configure a captcha provider with `captchaProvider`, `captchaSiteKey` and `captchaSecretKey` to honour `captcha` decisions. Supported providers: hCaptcha, reCAPTCHA (v2), Cloudflare Turnstile, and any compatible service with `custom` (for example the self-hosted [Wicketkeeper](https://github.com/a-ve/wicketkeeper)).

=== "Workflow"

    ```mermaid
    sequenceDiagram
        participant User
        participant TraefikPlugin
        User->>TraefikPlugin: Can I access that webpage
        create participant PluginCache
        TraefikPlugin-->>PluginCache: Does the User IP has a Crowdsec Decision ?
        PluginCache-->>TraefikPlugin: Yes a Catpcha Decision
        TraefikPlugin->>User: Please complete this captcha
        User->>TraefikPlugin: Fine, done!
        create participant ProviderCaptcha
        TraefikPlugin-->>ProviderCaptcha: Is the validation OK ?
        destroy ProviderCaptcha
        ProviderCaptcha-->>TraefikPlugin: Yes
        TraefikPlugin-->>PluginCache: Set the User IP Clean for captchaGracePeriodSeconds
        destroy PluginCache
        PluginCache-->>TraefikPlugin: Done
        TraefikPlugin->>User: 302, reload the page
        User->>TraefikPlugin: Can I access that webpage
        destroy TraefikPlugin
        TraefikPlugin->>Webserver: Forwarding this HTTP Request from User
        Webserver->>User: HTTP Response
    ```

!!! note "Ban and captcha on the same IP"

    In `live` and `none` mode the ban wins. In `stream` and `alone` mode the cache keeps the last decision received, so a newer captcha replaces the ban.

## Other decision types: `remediationFallback`

CrowdSec profiles can create decisions of any type, and AppSec hooks can return custom actions with `SetRemediation()`. `remediationFallback` decides what the plugin does with them:

| Value | Effect |
| --- | --- |
| `ban` (default) | Treat them as a ban |
| `captcha` | Treat them as a captcha (as a ban when no captcha provider is set) |
| `ignore` | Let the request through |

A `captcha` decision or AppSec action is also handled by the fallback when `captchaProvider` is not set.

When an IP has several decisions:

- in `live` and `none` mode, a ban wins over a captcha after the fallback is applied;
- in `stream` and `alone` mode the cache keeps one remediation per IP, so the last decision received wins. With `ignore`, the deletion of an ignored decision does not clear another decision on the same IP.

## Tell your backend or logs what happened

| Option | Effect |
| --- | --- |
| `remediationHeadersCustomName` | Adds a response header with the remediation applied: `ban`, `captcha`, `challenge`, or `solved-captcha` |
| `traceHeadersCustomName` | Makes the value of this request header (such as `X-Request-ID`) available as `{{ .TraceID }}` in your [ban page](../guides/ban-page.md#placeholders), so users can quote it |

With `remediationHeadersCustomName: cs-remediation`:

```console
$ curl -i http://localhost:8000/foo
HTTP/1.1 403 Forbidden
Cache-Control: no-store, private
Content-Type: text/html; charset=utf-8
Cs-Remediation: ban
```

Remediation pages are sent with `Cache-Control: no-store, private` so that no cache in front of Traefik keeps them after the decision ends.
