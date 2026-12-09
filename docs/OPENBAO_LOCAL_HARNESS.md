# GuardAxis Local OpenBao Development Harness (Q2.1 Loop 1)

> **Scope:** Local development only (`127.0.0.1:8200`, single-node Raft, Shamir seal/unseal). Single-node Raft provides local persistence across container restarts; it does **not** provide High Availability or production security.

## Release-audit status

The harness image is pinned to OpenBao `2.7.3`. It is suitable for live API contract tests when initialized, unsealed, and configured with tenant fixtures. It is not a production or HA deployment. CI currently verifies PostgreSQL and mocked provisioning paths; live OpenBao tests require an explicitly provisioned harness and are reported as skipped when it is unavailable.

The provisioning identity must be a dedicated least-privilege token. Do not use the bootstrap root token in GuardAxis runtime configuration. The root token is only for one-time local fixture setup and must remain outside the repository.

## 1. Generate Local TLS Certificates

```powershell
py -3.11 infra/openbao/generate_local_tls.py
```

This creates a local CA (`infra/openbao/tls/ca.crt`) and server certificate (`server.crt`/`server.key`) with SANs `localhost`, `openbao`, and `127.0.0.1`. All files under `infra/openbao/tls/` are gitignored.

## 2. Start OpenBao

```powershell
docker compose -f infra/openbao/compose.yaml up -d
```

## 3. Manual Shamir Initialization & Unseal

OpenBao starts **sealed** and **uninitialized**. Initialize deliberately:

```powershell
docker exec -e BAO_ADDR=https://127.0.0.1:8200 -e BAO_CACERT=/openbao/tls/ca.crt guardaxis-openbao-local bao operator init -key-shares=5 -key-threshold=3
```

**Security rule (external DPAPI custody):** Preserve the resulting Shamir unseal shares and initial root token **outside the repository** in an encrypted password/secret manager or encrypted at rest with Windows DPAPI (`CurrentUser` scope) at `%LOCALAPPDATA%\GuardAxis\openbao-local-init.dpapi` (with inheritance disabled and user-only ACLs on both the directory and file). Never leave plaintext `openbao-local-init.json` on disk, never commit credentials, and never store them in `.env`/Compose files or terminal logs.

### Protecting Initialization Output with Windows DPAPI (`CurrentUser`)

Pipe or read initialization output into a `CurrentUser`-scoped DPAPI binary blob (not Base64 or plaintext JSON) and restrict ACLs on both `%LOCALAPPDATA%\GuardAxis` and `%LOCALAPPDATA%\GuardAxis\openbao-local-init.dpapi`:

```powershell
Add-Type -AssemblyName System.Security
$dir = Join-Path $env:LOCALAPPDATA "GuardAxis"
$dst = Join-Path $dir "openbao-local-init.dpapi"
# Encrypt raw UTF-8 JSON bytes using CurrentUser DPAPI
$encBytes = [System.Security.Cryptography.ProtectedData]::Protect(
    [System.IO.File]::ReadAllBytes("$dir\openbao-local-init.json"),
    $null,
    [System.Security.Cryptography.DataProtectionScope]::CurrentUser
)
[System.IO.File]::WriteAllBytes($dst, $encBytes)
icacls $dir /inheritance:r /grant:r "${env:USERDOMAIN}\${env:USERNAME}:(OI)(CI)F"
icacls $dst /inheritance:r /grant:r "${env:USERDOMAIN}\${env:USERNAME}:F"
Remove-Item "$dir\openbao-local-init.json" -Force
```

### Recovering / Unsealing from the DPAPI Artifact

Decrypt in memory **only under the same Windows user account** that encrypted it (never write a decrypted plaintext file back to disk):

```powershell
Add-Type -AssemblyName System.Security
$dst = Join-Path $env:LOCALAPPDATA "GuardAxis\openbao-local-init.dpapi"
$decBytes = [System.Security.Cryptography.ProtectedData]::Unprotect(
    [System.IO.File]::ReadAllBytes($dst),
    $null,
    [System.Security.Cryptography.DataProtectionScope]::CurrentUser
)
$creds = [System.Text.Encoding]::UTF8.GetString($decBytes) | ConvertFrom-Json
[Array]::Clear($decBytes, 0, $decBytes.Length)
# Use $creds.unseal_keys_b64[0..2] interactively or via stdin to unseal, then clear $creds
```

> **DPAPI Recovery Limitations:** `DataProtectionScope::CurrentUser` binds decryption to the encrypting Windows user's profile and DPAPI master key. Another Windows user account, another machine, or a recreated/corrupted user profile cannot decrypt `openbao-local-init.dpapi`. If you need cross-machine or profile-independent recovery, also store the Shamir shares and root token in a reputable password/secret manager.

Unseal using 3 of the 5 key shares:

```powershell
docker exec -it -e BAO_ADDR=https://127.0.0.1:8200 -e BAO_CACERT=/openbao/tls/ca.crt guardaxis-openbao-local bao operator unseal
```

## 4. Verify Status & TLS Trust

Trust the local CA (`infra/openbao/tls/ca.crt`) via `BAO_CACERT` or `SSL_CERT_FILE` without disabling TLS verification:

```powershell
docker exec -e BAO_ADDR=https://127.0.0.1:8200 -e BAO_CACERT=/openbao/tls/ca.crt guardaxis-openbao-local bao status
```

## 5. Stop / Restart & Deliberate Volume Reset

```powershell
docker compose -f infra/openbao/compose.yaml stop
docker compose -f infra/openbao/compose.yaml start
```

After restarting, OpenBao returns in a **sealed** state and retains initialization state in the `guardaxis_openbao_raft_data` volume; run `bao operator unseal` again with the preserved quorum of shares.

> **Warning (Volume Reset):** Running `docker compose -f infra/openbao/compose.yaml down -v` **permanently destroys** the `guardaxis_openbao_raft_data` volume, including its current Shamir initialization and all stored OpenBao data. Use only for disposable local resets when no data needs preservation.

## 6. AppRole Credential File Permissions (Windows NTFS ACL Prerequisite)

When running `SecretFileCredentialProvider` (`OPENBAO_APPROLE_SECRET_FILE`):
- On Linux/POSIX hosts, `SecretFileCredentialProvider` programmatically rejects symlinks, non-regular files, and files with group/world permissions (`0o077`).
- On **Windows**, POSIX mode bits do not reflect NTFS permissions, and `SecretFileCredentialProvider` **does not programmatically verify NTFS ACLs**.
- **Required Windows operator action:** Before starting GuardAxis on Windows, configure restrictive NTFS ACLs on the `OPENBAO_APPROLE_SECRET_FILE`:
  1. Disable ACL inheritance (`/inheritance:r`).
  2. Remove broad `Users`, `Authenticated Users`, and `Everyone` access.
  3. Grant read access (`R`) solely to the dedicated service account running GuardAxis (and `SYSTEM` / `Administrators` only if operationally required).
