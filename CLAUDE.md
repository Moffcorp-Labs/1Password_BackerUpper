# 1Password BackerUpper

Data label: internal
Vault: none. The repo holds no secrets and no `op://` references.
Linear: none.

- Version 2: one Go package (`main.go`, `backup.go`) that runs in a container and calls the `op` CLI. Version 1 (PowerShell) is on branch `v1-powershell`.
- Go is not installed on `jump01`. Test: `docker run --rm -v "$PWD":/src -w /src -e GOFLAGS=-buildvcs=false golang:1.25 sh -c "gofmt -l . && go vet ./... && go test ./..."`
- Image: `docker build -t backerupper:alpha .`
- The tests use a fake `op` (`testdata/fake-op`). Not covered by a test: a real 1Password account.
- Rules: no plaintext on disk, no title or value in a log, each export failure is counted, base images pinned by digest.
