# Contributing to vexconv

Thanks for your interest in contributing. This project follows the [Code of Conduct](CODE_OF_CONDUCT.md).

## Before you start

- For bugs, open an issue with the input document (or a minimal excerpt), the command or code you ran, and the output you expected.
- For larger changes or new features, open an issue first so we can agree on the approach before you write code.
- Security issues are not reported as issues, see [SECURITY.md](SECURITY.md).

## Development

Requirements: Go 1.27.3 or later (see `go.mod`).

```sh
git clone https://github.com/LanceTheDev/vexconv.git
cd vexconv
go test ./...
```

Before opening a pull request, make sure these pass; CI runs the same checks:

```sh
test -z "$(gofmt -l .)"
go vet ./...
go test -race ./...
```

## Guidelines

- **Design decisions:** behaviour that is a deliberate choice (mappings, what is skipped or rejected) is recorded in [docs/decisions.md](docs/decisions.md). If your change alters such behaviour, update the relevant entry and explain the reason.
- **Library rules:** the `vexconv` package does not read environment variables or files, does not log, and does not modify its input. Report outcomes through return values (`Report`, errors).
- **Tests:** add or update table-driven tests for every behaviour change. Base test data on real-world documents where possible.
- **Dependencies:** keep them minimal; discuss new ones in the issue first.

## Commits and pull requests

- Use [Conventional Commits](https://www.conventionalcommits.org): `type(scope): subject`, e.g. `fix(purl): lowercase oci repository_url`.
- Keep pull requests focused on one change.
- Add a line to the `Unreleased` section of [CHANGELOG.md](CHANGELOG.md) for user-visible changes.

## License

By contributing, you agree that your contributions are licensed under the [Apache License 2.0](LICENSE).
