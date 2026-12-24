# Contributing

Thanks for helping! Bug reports, documentation fixes and pull requests are all welcome.

## Issues

- Search the existing issues first, then use the bug report or feature request template.
- For a bug, set `logLevel: DEBUG` and include the logs and your configuration, with keys and IPs removed.
- For a large change, open an issue before writing the code so we can agree on the approach.
- For a vulnerability, follow [SECURITY.md](SECURITY.md) instead of opening an issue.

## Development

You need Go 1.22, [golangci-lint](https://golangci-lint.run) v1.63.4 and Docker.

| Command | What it does |
|---|---|
| `make run_local` | Start Traefik and CrowdSec with your local copy of the plugin |
| `make lint` | Run the linter |
| `make test` | Run the unit tests |
| `make yaegi_test` | Run the tests with Yaegi |
| `make e2e_mock` | Run the end-to-end tests against a real Traefik and a mock LAPI |
| `make vendor` | Update `vendor/` after a dependency change |

Traefik runs the plugin with the [Yaegi](https://github.com/traefik/yaegi) interpreter, not as compiled Go. Code that compiles can still fail there, so:

- do not use language or standard library features newer than Go 1.22
- run `make yaegi_test` with Yaegi v0.16.1, from a checkout at `$GOPATH/src/github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin`
- avoid new dependencies when you can, and commit `vendor/` when you add one

## Pull requests

- Branch from `main` and keep each pull request to one change.
- Add or update tests when you change behavior, and document a new or changed option in `docs/reference/configuration.md` (a test fails when one is missing). A new documentation page goes in the `mkdocs.yml` nav and in `docs/llms.txt`, which a test also checks.
- Start the title with an emoji, as in the git history: 🐛 fix, ✨ feature, ⚡ performance, 🔒️ security, 📝 documentation, ✅ tests, ⬆️ dependencies.
- CI must pass, and a maintainer must review the change before it is merged.

## Governance

The [maintainers](MAINTAINERS.md) make decisions by consensus, in issues and pull requests. If they cannot agree, the lead maintainer decides.

Contributions are released under the [license](LICENSE) of the project.
