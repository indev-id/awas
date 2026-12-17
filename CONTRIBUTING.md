# Contributing

Thanks for helping. A new rule or a false alarm report is worth as much as code.

- **Issues are public.** Remove addresses, names and tokens from log lines first.
- **A security problem in awas** is reported [privately](SECURITY.md).
- For anything bigger than a small fix, open an issue first.

## Add a rule

Rules live in [rules/default.yaml](rules/default.yaml). Every rule needs samples that must
match **and** ordinary requests that must not. Then run:

```bash
cargo run -- rules --test
```

## Check your change

```bash
cargo fmt && cargo clippy --all-targets -- -D warnings && cargo test
```

Without Rust installed, use Docker:

```bash
docker build -t awas-dev -f packaging/dev.Dockerfile packaging
```

```bash
docker run --rm -v "$PWD:/src" -v awas-cargo:/usr/local/cargo/registry -v awas-target:/target awas-dev cargo test
```

To attack real OpenSSH, nginx, Apache and Caddy servers in containers and check the verdicts:

```bash
sh tests/lab/run.sh
```

## What must stay true

- Attempts alone never score "critical". That needs evidence that something worked.
- Log text is written by attackers. Anything stored or shown goes through `text::sample`.
- awas reads and explains. It doesn't block, delete or change anything.

## License

awas is under the [GPL-3.0-or-later](LICENSE). By contributing you agree that your work is
published under it too. You keep your copyright.
