# Contributing to Sharable Security Scanner

Thank you for contributing to **Sharable Security Scanner**!

## License

This repository is licensed under the **Apache License 2.0** (see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE)). All trademarks and brand assets remain subject to [`TRADEMARKS.md`](TRADEMARKS.md).

## Contributor License Agreement (CLA)

Before we can merge a pull request, you must agree to the Sharable Contributor License Agreement ([`CLA.md`](CLA.md)). By submitting a pull request, you confirm that you have read and agree to the CLA (or will sign it via the automated CLA check on your PR).

## Development workflow

1. Fork the repository and create a branch from `main`.
2. Make focused changes and add tests for new rules, parsers, or fixes.
3. Verify your changes locally:
   ```sh
   pnpm test
   pnpm typecheck
   pnpm lint
   pnpm build:web
   ```
4. Open a pull request describing what changed and why.

## Security issues

Please **do not** open public issues for security vulnerabilities in the scanner itself. Report them privately to `security@sharable.work` (or via GitHub Security Advisories).
