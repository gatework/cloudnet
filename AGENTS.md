Follow [go-standards/STANDARD.md v1.2.0](https://github.com/gatework/go-standards/blob/v1.2.0/STANDARD.md).

cloudnet has three published Go modules. Preserve the v0.1 CLI schemas, provider identities, SQLite migrations and receipt recovery semantics when changing implementation. Live-cloud acceptance is a separate operator activity.

Run `make check` at the repository root. It validates each module against its published dependencies, then exercises all three working copies together. For changes to tags, archives or GitHub Actions, also test the steps in [the release guide](docs/release.md).
