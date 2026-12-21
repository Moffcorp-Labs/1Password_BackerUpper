# 1Password Service Account Setup

## Overview

The backup authenticates to 1Password via a **Service Account** -- a non-human identity designed for automation. Service accounts have their own token and can only access vaults explicitly granted to them.

## Step 1: Create the Service Account

1. Sign in to [1Password.com](https://start.1password.com) as an **Owner** or **Administrator**
2. Navigate to **Settings → Service Accounts** (under Integrations)
3. Click **Create Service Account**
4. Configure:
   - **Name**: `BCDR-Backup` (or similar descriptive name)
   - **Expires**: Set to your org's policy (or "Never" for long-lived automation)

## Step 2: Grant Vault Access

**Grant access to EVERY vault in your organization:**

1. On the service account page, click **Add Vault Access**
2. Select each vault and grant **Read Items** permission
3. Repeat for ALL vaults -- the service account can only backup vaults it can read

**Minimum required permissions per vault:**
- Read Items ✅
- Write Items ❌ (not needed for backup)
- Manage Vault ❌ (not needed)

## Step 3: Copy the Token

After creation, 1Password displays the service account token **once**. It starts with `ops_`.

1. Copy the token immediately
2. Put it in `backerupper.env` on the backup host, as the README shows, and run `chmod 600 backerupper.env`
3. The token cannot be viewed again -- if lost, you must regenerate it

Do not put the token in a command line, in `compose.yaml` or in git.

## Future Vault Access -- SOP

**1Password service accounts do NOT automatically gain access to new vaults, and vault access CANNOT be modified after creation.** The only way to add vaults is to create a new service account.

When ANY new vault is created in your organization:

1. Create a new service account in **Settings → Service Accounts**
2. Grant **Read Items** to ALL vaults
3. Replace the token in `backerupper.env`
4. Run `docker compose run --rm backup check` and confirm that the new vault is in the list
5. Delete the old service account

A vault that the service account cannot read is not in the backup, and the backup shows no error for it.

### Recommended: Add to Vault Creation Checklist

Add this step to your organization's vault creation procedure:

> **After creating a new vault:**
> - [ ] Create a new backup service account with access to all vaults, and replace the token
> - [ ] Run `docker compose run --rm backup check` and confirm that the new vault is in the list

## Token Rotation

To rotate the service account token:

1. Go to **Settings → Service Accounts → BCDR-Backup**
2. Click **Regenerate Token**
3. Copy the new token
4. Replace the token in `backerupper.env` on the backup host
5. Run one backup and check that the exit code is 0

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| Exit code 1, "no vaults accessible" | Service account has no vault grants | Grant vault access in admin console |
| Exit code 1 with an `op` authentication error | Token expired or regenerated | Put the current token in `backerupper.env` |
| A vault is not in the log | New vault not shared with service account | Add vault access per SOP above |
| Exit code 2 with item errors | Service account lacks Read Items | Edit vault access in admin console |
