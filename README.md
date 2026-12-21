# 1Password BackerUpper

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

> **Version 2 is an ALPHA.** It is not tested against a real 1Password account yet. Do not use it as your only backup.
> The PowerShell version for Windows (version 1) is on the [`v1-powershell`](https://github.com/Moffcorp-Labs/1Password_BackerUpper/tree/v1-powershell) branch. It gets security fixes only.

A container that backs up every 1Password vault a service account can read to one encrypted archive, then exits.

## How It Works

```
your scheduler (cron, compose, Kubernetes CronJob)
  └─ backerupper container
       ├─ reads vaults, items (archived items included), documents and attachments with the op CLI
       ├─ streams them through tar → gzip → age encryption, in memory
       ├─ writes /backup/BCDR_1PW_<UTC timestamp>.tar.gz.age
       ├─ prunes archives older than the retention window (only after a complete backup)
       └─ exits with 0 (complete), 1 (no backup) or 2 (incomplete backup)
```

- **No plaintext on disk.** The export goes directly into the encrypted stream.
- **The container cannot decrypt its own archives.** It holds only the `age` public key. The private key stays in your safe.
- **No software of ours is necessary to recover.** The standard `age` and `tar` tools open an archive. See [docs/RECOVERY.md](docs/RECOVERY.md).

## Quick Start

1. **Make the recovery key** with [`age`](https://age-encryption.org), on a trusted computer and not on the backup host:

   ```bash
   age-keygen -o recovery-key.txt
   ```

   The command prints the public key (`age1...`). Print `recovery-key.txt`, put it in a physical safe, then delete the file.

2. **Create a 1Password service account** with read access to each vault. See [docs/SERVICE-ACCOUNT-SETUP.md](docs/SERVICE-ACCOUNT-SETUP.md). Save its token in a file `op_token` that only you can read.

3. **Build the image:**

   ```bash
   docker build -t backerupper .
   ```

4. **Prepare the backup folder.** The container runs as user ID 65532:

   ```bash
   mkdir -p backups && sudo chown 65532:65532 backups && sudo chmod 700 backups
   ```

5. **Run a backup.** Put your public key in `AGE_RECIPIENT` in [compose.yaml](compose.yaml), then:

   ```bash
   docker compose run --rm backup
   ```

   Then check the exit code with `echo $?`.

6. **Schedule it** with the scheduler you already have, for example cron: `0 2 * * * cd /opt/backerupper && docker compose run --rm backup`. Alert on each exit code that is not 0.

## Configuration

| Variable | Default | Description |
|---|---|---|
| `OP_SERVICE_ACCOUNT_TOKEN` | | The service account token. |
| `OP_SERVICE_ACCOUNT_TOKEN_FILE` | | Path of a file that holds the token. Used when the variable above is empty. Preferred: it keeps the token out of `docker inspect`. |
| `AGE_RECIPIENT` | required | The `age` public key. One or more, one key on each line. |
| `BACKUP_DIR` | `/backup` | Where archives go. |
| `RETENTION_DAYS` | `7` | Archives older than this are removed after a complete backup. |

## Exit Codes

| Code | Meaning | What to do |
|---|---|---|
| 0 | Complete backup. | Nothing. |
| 2 | Incomplete backup: one or more vaults, items or files failed. The archive is kept and no old archive is pruned. | Read the log lines with `"level":"ERROR"`. |
| 1 | No backup. No archive was written. | Read the log. Check the token and the configuration. |

Logs are JSON lines on stderr. They contain IDs and counts, never titles, values or file content.

## Security Model

| Secret | Where it is | Who can use it |
|---|---|---|
| 1Password data | Encrypted `.tar.gz.age` archives | Only the holder of the recovery key |
| Recovery key (private) | **Physical safe only** | Never on the backup host |
| Public key | `AGE_RECIPIENT` | Encrypt only |
| Service account token | Secret file or environment variable | The container, read-only vault access |

Run the container as [compose.yaml](compose.yaml) does: read-only root filesystem, all capabilities dropped, no new privileges, non-root user, no published port. Allow network egress only to 1Password.

**Limits:**
- `age` proves that an archive was not changed after it was made. It does not prove who made it: a person with the public key and write access to the backup folder can put a complete forged archive there. Restrict write access to that folder.
- A service account does not get access to new vaults automatically. A vault it cannot read is not in the backup and makes no error. See the SOP in [docs/SERVICE-ACCOUNT-SETUP.md](docs/SERVICE-ACCOUNT-SETUP.md).

## What the Alpha Does Not Do

- Restore into 1Password. Recovery gives you the JSON and the files; you put them back by hand or with `op`.
- Export extra files attached to a Document item.
- Publish an image. You build it yourself.
- Read archives of version 1. Use the version 1 restore script for those.

## Development

```bash
docker run --rm -v "$PWD":/src -w /src -e GOFLAGS=-buildvcs=false golang:1.25 sh -c "go vet ./... && go test ./..."
```

The tests use a fake `op` ([testdata/fake-op](testdata/fake-op)). See [CONTRIBUTING.md](CONTRIBUTING.md). For security reports, see [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
