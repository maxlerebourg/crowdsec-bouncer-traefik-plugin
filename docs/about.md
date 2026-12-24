# About

[mathieuHa](https://github.com/mathieuHa) and [maxlerebourg](https://github.com/maxlerebourg) have been using Traefik since 2020 at [Primadviz](https://primadviz.com). Coming from web development and security engineering, they wanted to bring a very promising technology, CrowdSec, to the edge router they love.

They first came across [fbonalair/traefik-crowdsec-bouncer](https://github.com/fbonalair/traefik-crowdsec-bouncer), which used Traefik's forward auth middleware: every request went through a web server, which then called another web service, the CrowdSec LAPI, to decide on the source IP. After proposing improvements such as a streaming mode and a local cache, they used the Traefik hackathon to implement the bouncer directly as a Traefik plugin: faster, and available to everyone on [plugins.traefik.io](https://plugins.traefik.io/plugins/6335346ca4caa9ddeffda116/crowdsec-bouncer-traefik-plugin).

The project is maintained by both of them, see [MAINTAINERS.md](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/blob/main/MAINTAINERS.md).

## Contributing

See the [contributing guide](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/blob/main/CONTRIBUTING.md) and the [security policy](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/blob/main/SECURITY.md).

Issues and pull requests are welcome on [GitHub](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin).

This documentation lives in the [`docs/`](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/tree/main/docs) directory. To preview it locally:

```bash
pip install -r docs/requirements.txt
zensical serve
```

then open <http://127.0.0.1:8000>.

## License

[Apache License 2.0](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/blob/main/LICENSE).
