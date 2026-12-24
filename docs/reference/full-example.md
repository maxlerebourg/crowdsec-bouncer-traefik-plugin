# Full example

Every option in one dynamic configuration, with its default or an example value. Secrets can also be read from files with the `...File` variants, see [secrets from files](../guides/secrets-from-files.md). You don't need most of them: start from the [installation](../getting-started/installation.md) example and add what you need.

```yaml title="dynamic.yml"
http:
  routers:
    my-router:
      rule: host(`whoami.localhost`)
      service: service-foo
      entryPoints:
        - web
      middlewares:
        - crowdsec

  services:
    service-foo:
      loadBalancer:
        servers:
          - url: http://127.0.0.1:5000

  middlewares:
    crowdsec:
      plugin:
        bouncer:
          enabled: false
          logLevel: DEBUG
          logFormat: common
          logFilePath: ""
          updateIntervalSeconds: 60
          updateMaxFailure: 0
          streamStartupBlock: true
          defaultDecisionSeconds: 60
          remediationStatusCode: 403
          remediationFallback: ban
          httpTimeoutSeconds: 10
          crowdsecMode: live
          crowdsecAppsecEnabled: false
          crowdsecAppsecScheme: ""
          crowdsecAppsecHost: crowdsec:7422
          crowdsecAppsecPath: "/"
          crowdsecAppsecFailureBlock: true
          crowdsecAppsecUnreachableBlock: true
          crowdsecAppsecTimeoutMilliseconds: 0
          crowdsecAppsecBodyLimit: 10485760
          crowdsecAppsecUnreadableBodyBlock: true
          crowdsecAppsecExcludedLocations:
            - /healthz
            - registry.example.com/v2/
          crowdsecAppsecKey: privateKey-foo
          crowdsecAppsecTlsInsecureVerify: false
          crowdsecAppsecTlsCertificateAuthority: ""
          crowdsecAppsecTlsCertificateBouncer: ""
          crowdsecAppsecTlsCertificateBouncerKey: ""
          crowdsecLapiKey: privateKey-foo
          crowdsecLapiScheme: http
          crowdsecLapiHost: crowdsec:8080
          crowdsecLapiPath: "/"
          crowdsecLapiOrigins:
            - crowdsec
            - cscli
          crowdsecLapiScenariosContaining: []
          crowdsecLapiScenariosNotContaining:
            - crowdsecurity/http-crawl-non_statics
          crowdsecLapiTLSInsecureVerify: false
          crowdsecCapiMachineId: login
          crowdsecCapiPassword: password
          crowdsecCapiScenarios:
            - crowdsecurity/http-path-traversal-probing
            - crowdsecurity/http-xss-probing
            - crowdsecurity/http-generic-bf
          forwardedHeadersTrustedIPs:
            - 10.0.10.23/32
            - 10.0.20.0/24
          clientTrustedIPs:
            - 192.168.1.0/24
          forwardedHeadersCustomName: X-Custom-Header
          remediationHeadersCustomName: cs-remediation
          redisCacheEnabled: false
          redisCacheHost: "redis-primary:6379"
          redisCacheReadHosts:
            - "redis-replica-1:6379"
            - "redis-replica-2:6379"
          redisCachePassword: password
          redisCacheDatabase: "5"
          redisCacheUnreachableBlock: true
          crowdsecLapiTLSCertificateAuthority: |-
            -----BEGIN CERTIFICATE-----
            MIIEBzCCAu+gAwIBAgICEAAwDQYJKoZIhvcNAQELBQAwgZQxCzAJBgNVBAYTAlVT
            ...
            Q0veeNzBQXg1f/JxfeA39IDIX1kiCf71tGlT
            -----END CERTIFICATE-----
          crowdsecLapiTLSCertificateBouncer: |-
            -----BEGIN CERTIFICATE-----
            MIIEHjCCAwagAwIBAgIUOBTs1eqkaAUcPplztUr2xRapvNAwDQYJKoZIhvcNAQEL
            ...
            RaXAnYYUVRblS1jmePemh388hFxbmrpG2pITx8B5FMULqHoj11o2Rl0gSV6tHIHz
            N2U=
            -----END CERTIFICATE-----
          crowdsecLapiTLSCertificateBouncerKey: |-
            -----BEGIN RSA PRIVATE KEY-----
            MIIEogIBAAKCAQEAtYQnbJqifH+ZymePylDxGGLIuxzcAUU4/ajNj+qRAdI/Ux3d
            ...
            ic5cDRo6/VD3CS3MYzyBcibaGaV34nr0G/pI+KEqkYChzk/PZRA=
            -----END RSA PRIVATE KEY-----
          captchaProvider: hcaptcha
          captchaSiteKey: FIXME
          captchaSecretKey: FIXME
          captchaGracePeriodSeconds: 1800
          captchaFilePath: /captcha.html
          captchaCustomJsUrl: ""
          captchaCustomValidateUrl: ""
          captchaCustomKey: ""
          captchaCustomResponse: ""
          banFilePath: /ban.html
          traceHeadersCustomName: X-Request-ID
          metricsUpdateIntervalSeconds: 600
```

!!! note

    This example sets `enabled: false`. Set it to `true` to activate the plugin.
