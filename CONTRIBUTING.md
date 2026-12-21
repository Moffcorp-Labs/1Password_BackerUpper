# Contributing

Thanks for your interest in contributing to 1Password BackerUpper!

## Getting Started

1. Fork the repository
2. Create a branch: `git checkout -b feat/my-feature`
3. Make your changes, with a test
4. Run the checks (Docker is the only tool you need):

   ```bash
   docker run --rm -v "$PWD":/src -w /src -e GOFLAGS=-buildvcs=false golang:1.25 sh -c "gofmt -l . && go vet ./... && go test ./..."
   ```

5. Push and open a PR against `main`

## Rules

- **Small.** One package, the standard library first. A new dependency needs a strong reason: each one is code that runs next to every secret of the organization.
- **No plaintext on disk.** Vault data goes from `op` into the encrypted stream and nowhere else.
- **No secret in a log.** Log IDs and counts. Never log a title, a field value, a file name or file content.
- **A failure is counted, never hidden.** A vault, item or file that cannot be exported must add to the failure count.
- **Base images stay pinned by digest** in the `Dockerfile`.

## Pull Requests

- One logical change per PR
- Say how you tested it
- Update the docs if behavior changes
- PRs are squash-merged into `main`

Version 1 (PowerShell) is on the `v1-powershell` branch and takes security fixes only.

## Reporting Issues

- Use GitHub Issues for bugs and feature requests
- For security vulnerabilities, see [SECURITY.md](SECURITY.md)
