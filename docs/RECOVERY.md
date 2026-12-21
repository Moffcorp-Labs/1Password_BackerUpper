# Recovery Runbook

This runbook is for archives of version 2 (`.tar.gz.age`). For archives of version 1 (`.zip.cms`), use `docs/RECOVERY.md` on the [`v1-powershell`](https://github.com/Moffcorp-Labs/1Password_BackerUpper/tree/v1-powershell) branch.

## What You Need

1. **The archive:** `BCDR_1PW_<timestamp>.tar.gz.age` from the backup folder.
2. **The recovery key:** the `age` private key from the physical safe. It starts with `AGE-SECRET-KEY-`.
3. **A trusted computer** with [`age`](https://age-encryption.org) and `tar`. BackerUpper and 1Password are not necessary.

## Decrypt and Extract

1. Type the recovery key into a file `recovery-key.txt`.
2. Run:

   ```bash
   mkdir restore && age -d -i recovery-key.txt BCDR_1PW_20261221_020000.tar.gz.age | tar -xz -C restore
   ```

   `age` checks the archive while it decrypts. If the archive was changed or damaged, `age` stops with an error. Do not use a partial result.

## What Is in the Archive

```
manifest.json                                   -- counts, op version, failures
vaults/<vault-id>/vault.json                    -- vault name and metadata
vaults/<vault-id>/items/<item-id>.json          -- one item, as `op item get --format json` gives it
vaults/<vault-id>/documents/<item-id>/<title>   -- the file of a Document item
vaults/<vault-id>/attachments/<item-id>/<file-id>/<name>  -- a file attached to another item
```

**Check `failures` in `manifest.json` first.** If it is not 0, the backup was incomplete: use an older archive for the missing data.

## Put Data Back into 1Password

Version 2 does not have an automatic restore. Use the JSON as the source and create the items in the 1Password app, or with the `op` CLI (`op item create --template <file>`, `op document create <file>`). Archived items come back as normal items.

## After the Recovery

- [ ] Delete `recovery-key.txt` and the `restore` folder from the computer.
- [ ] Put the printed recovery key back in the safe.

## Recovery Test

Do this test each quarter:

1. Take the latest archive and the recovery key.
2. Decrypt and extract on a computer that is not the backup host.
3. Check that `failures` is 0 and that the vault and item counts in `manifest.json` are as you expect.
4. Open one document and one attachment.
5. Delete the extracted data and record the date of the test.
