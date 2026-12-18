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

## Releasing (maintainers)

`main` only accepts pull requests with a passing `test` check, so the release commit goes through one too.

Enable the git hooks once per clone with `git config core.hooksPath .githooks`. The `pre-push` hook rejects a `v*` tag if [CHANGELOG.md](CHANGELOG.md) has no section for it in the tagged commit.

1. On a branch `release/vx.y.z`, move the `Unreleased` entries in [CHANGELOG.md](CHANGELOG.md) to a new section `## [x.y.z] - YYYY-MM-DD` and update the compare links at the bottom.
2. Check the release config locally (optional): `goreleaser check && goreleaser release --snapshot --clean`.
3. Commit as `chore(release): vx.y.z`, open a pull request and merge it.
4. Once CI on `main` has passed, tag the merged commit and push the tag:

   ```sh
   git switch main && git pull --ff-only
   git tag vx.y.z && git push origin vx.y.z
   ```

Never move or delete a published tag: the Go module proxy caches versions permanently. Release a new patch version instead.

The [release workflow](.github/workflows/release.yml) runs the tests, builds the binaries and the image, publishes the GitHub release with the changelog section as notes, pushes `ghcr.io/lancethedev/vexconv`, and attests both. It fails before publishing anything if the changelog has no section for the tag.

## License

By contributing, you agree that your contributions are licensed under the [Apache License 2.0](LICENSE).
