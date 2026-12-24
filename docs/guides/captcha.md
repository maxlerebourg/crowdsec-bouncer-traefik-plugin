# Captcha

Instead of banning outright, CrowdSec can give an IP a `captcha` decision. The plugin then shows a captcha page; once it is solved, the client gets through for `captchaGracePeriodSeconds` (30 minutes by default), after which a new captcha is asked if the decision still runs.

![The captcha page with hCaptcha](../assets/images/captcha-page.png){ width="560" loading=lazy }

Supported providers:

| `captchaProvider` | Service |
| --- | --- |
| `hcaptcha` | [hCaptcha](https://www.hcaptcha.com/) |
| `recaptcha` | [Google reCAPTCHA](https://www.google.com/recaptcha/about/) v2 (checkbox) |
| `turnstile` | [Cloudflare Turnstile](https://www.cloudflare.com/products/turnstile/) |
| `custom` | Any compatible service, such as the self-hosted [Wicketkeeper](https://github.com/a-ve/wicketkeeper). See [below](#custom-provider) |

## 1. Get keys from the provider

Register your domain with the provider to get a **site key** (public, used in the page) and a **secret key** (used by the plugin to verify answers).

For reCAPTCHA, choose **v2 ("I'm not a robot" checkbox)** and list the domains to protect:

![reCAPTCHA admin console](../assets/images/recaptcha-admin.png){ loading=lazy }

!!! tip "Test keys"

    hCaptcha and Turnstile publish test keys that always pass, handy for a first try. The screenshot above uses hCaptcha's site key `10000000-ffff-ffff-ffff-000000000001` with secret `0x0000000000000000000000000000000000000000`.

## 2. Give Traefik the captcha template

The plugin renders `captcha.html`, which it does not ship inside Traefik: [download it](https://raw.githubusercontent.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/main/captcha.html) and mount it into the Traefik container.

```yaml title="docker-compose.yml"
services:
  traefik:
    volumes:
      - ./captcha.html:/captcha.html:ro
```

!!! warning

    Since v1.8.4 the middleware fails to start when the captcha template cannot be loaded and a provider is set: check Traefik's logs if the middleware disappears.

## 3. Configure the middleware

```yaml
captchaProvider: hcaptcha
captchaSiteKey: <site key>
captchaSecretKey: <secret key>        # or captchaSecretKeyFile
captchaGracePeriodSeconds: 1800
captchaFilePath: /captcha.html        # default
```

The plugin must reach the provider's verification endpoint from Traefik (for example `https://api.hcaptcha.com/siteverify`), and the visitor's browser must load the provider's script.

## 4. Make CrowdSec take captcha decisions

By default CrowdSec profiles only ban. Edit `/etc/crowdsec/profiles.yaml` to issue captchas, for example **captcha while the IP has 3 decisions or fewer in the last 24 hours (so up to 4 captchas), then ban**:

```yaml title="profiles.yaml"
--8<-- "examples/captcha/profiles.yaml"
```

The example also ships [`profiles_captcha_only.yaml`](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/blob/main/examples/captcha/profiles_captcha_only.yaml), which always answers with a captcha. See CrowdSec's [captcha profile documentation](https://docs.crowdsec.net/docs/next/local_api/profiles/captcha_profile/).

## Try it

```bash
make run_captcha
docker exec crowdsec cscli decisions add --ip 10.0.0.20 -d 4h --type captcha
```

Replace `10.0.0.20` with the IP Traefik sees for you, then open <http://localhost:8000/foo>.

![cscli decisions list with a captcha decision](../assets/images/cscli-decision-captcha.png){ loading=lazy }

!!! note

    The captcha page is served with status `200`. Look for the `remediationHeadersCustomName` header, if set, to tell it apart from your application.

??? example "examples/captcha/docker-compose.yml"

    ```yaml
    --8<-- "examples/captcha/docker-compose.yml"
    ```

## Workflow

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

If an IP has both a `ban` and a `captcha` decision, the ban wins in `live` and `none` mode. In `stream` and `alone` mode the last decision received wins.

## Customize the page

`captcha.html` is a Go template. Keep these placeholders, which the plugin fills in:

| Placeholder | Value |
| --- | --- |
| `{{ .FrontendJS }}` | URL of the provider's script |
| `{{ .FrontendKey }}` | CSS class of the provider's widget (`h-captcha`, `g-recaptcha`, `cf-turnstile`) |
| `{{ .SiteKey }}` | Your site key |

The form must POST the provider's response field back to the same URL; the bundled template does it in `captchaCallback`.

!!! tip "Content-Security-Policy"

    A `headers` middleware listed before the bouncer also applies its headers to the captcha page, so its CSP must allow the provider's domains. Otherwise list it after the bouncer, and write the captcha page's CSP in the template with a `<meta http-equiv="Content-Security-Policy">` tag that allows the provider's domains.

## Custom provider

`captchaProvider: custom` works with any service that follows the same pattern as hCaptcha: a script that renders a widget in a `div`, and a verification endpoint that takes the `secret` and `response` as `application/x-www-form-urlencoded` and answers with `Content-Type: application/json` and a boolean `success` field.

| Option | Meaning | hCaptcha equivalent |
| --- | --- | --- |
| `captchaCustomJsUrl` | Script loaded by the page | `https://hcaptcha.com/1/api.js` |
| `captchaCustomKey` | CSS class of the widget `div` | `h-captcha` |
| `captchaCustomResponse` | Name of the form field posted back to Traefik | `h-captcha-response` |
| `captchaCustomValidateUrl` | Verification endpoint, called by the plugin | `https://api.hcaptcha.com/siteverify` |

The script must call the `data-callback` of the widget `div` if you keep the bundled template.

The [custom-captcha example](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/tree/main/examples/custom-captcha) runs [Wicketkeeper](https://github.com/a-ve/wicketkeeper), a self-hosted proof-of-work captcha:

```yaml
- "traefik.http.middlewares.crowdsec.plugin.bouncer.captchaProvider=custom"
- "traefik.http.middlewares.crowdsec.plugin.bouncer.captchaCustomJsUrl=http://captcha.localhost:8000/fast.js"
- "traefik.http.middlewares.crowdsec.plugin.bouncer.captchaCustomValidateUrl=http://wicketkeeper:8080/v0/siteverify"
- "traefik.http.middlewares.crowdsec.plugin.bouncer.captchaCustomKey=wicketkeeper"
- "traefik.http.middlewares.crowdsec.plugin.bouncer.captchaCustomResponse=wicketkeeper_solution"
```

```bash
make run_custom_captcha
docker exec crowdsec cscli decisions add --ip 10.0.0.20 -d 10m --type captcha
```

??? example "examples/custom-captcha/docker-compose.yml"

    ```yaml
    --8<-- "examples/custom-captcha/docker-compose.yml"
    ```
