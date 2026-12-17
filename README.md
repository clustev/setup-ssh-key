# SSH Key Manager

Manage SSH profiles and install, verify, and rotate public keys from a single Bash script. Use the keyboard-driven menu for interactive setup or run individual commands from your terminal.

[Download v4.2.0](https://github.com/clustev/setup-ssh-key/releases/tag/v4.2.0) · [Browse the source](setup-ssh-key.sh) · [Report an issue](https://github.com/clustev/setup-ssh-key/issues)

## Quick start

Download `setup-ssh-key-v4.2.0.sh` and `SHA256SUMS` from the release into the same directory. Check the download before running it.

```bash
shasum -a 256 -c SHA256SUMS  # macOS
# On Linux, use sha256sum -c SHA256SUMS
chmod +x setup-ssh-key-v4.2.0.sh
./setup-ssh-key-v4.2.0.sh --self-test
./setup-ssh-key-v4.2.0.sh
```

To run the repository version instead, clone it and start the executable directly.

```bash
git clone https://github.com/clustev/setup-ssh-key.git
cd setup-ssh-key
./setup-ssh-key.sh --self-test
./setup-ssh-key.sh
```

Use **↑ / ↓** to move, **Enter** to select, and **Esc** or **Q** to go back. Keys **1–9** are optional shortcuts. Run as the local user who owns the SSH profiles.

## Add your first server

Preview the settings without opening an SSH connection or writing any files. Replace the example hostname and username with your own.

```bash
./setup-ssh-key.sh --dry-run --host app.example.com --user alice --alias app
```

When the preview looks right, run the setup wizard. You need a working way to sign in to the remote account. Verify the server fingerprint before accepting a new host key.

```bash
./setup-ssh-key.sh --add --host app.example.com --user alice --alias app
./setup-ssh-key.sh --check app
ssh app
```

The last command uses the alias saved in your SSH config. For a nonstandard port, add `--port 2222` during setup. Use `--login-key PATH` for the initial login and `--key PATH` for the key you want to install.

## Common tasks

| Command | Purpose |
| --- | --- |
| `--list` or `--find TEXT` | Browse saved profiles or search by name, group, and tags |
| `--edit app` | Update connection settings, alias, and metadata |
| `--new-key app` | Install a new key and keep the previous access method |
| `--rotate app` | Verify a replacement key and optionally revoke the old key on Unix |
| `--dashboard both 5 10` | Check TCP and SSH with five parallel workers and a ten-second timeout |
| `--diagnose app` or `--report app` | Investigate connection failures or save a redacted report |
| `--keys` | Generate key pairs, check permissions, and manage the SSH agent |
| `--backups` | Compare or restore local settings |
| `--exchange` | Import or export profiles in JSON, CSV, or TSV |
| `--remove app` | Remove only the local registry entry |
| `--delete app` | Select additional cleanup actions, including key removal |
| `--help` | Show all commands and exit codes |

## Key rotation and recovery

Choose **Manage servers → your server → Set a new key**. If the current key no longer works, select another authorized key or password login if the server allows it. Keep a working session open until you verify a new connection.

Exit code **3** means the key was installed but the local profile was not updated. Check the remote account and local configuration before retrying.

Local backups cover the registry, profile metadata, and SSH config. They cannot restore deleted private keys or reverse remote changes. Exports include server names, usernames, and key paths. Review them before sharing.

## Requirements and platform notes

- **Local machine** — Bash, the OpenSSH client suite, and standard Unix utilities. Tested with Bash 3.2 and 5.2 on macOS. No local Python or build step is required.
- **Unix servers** — Normal setup uses a shell. Optional permission repair on Linux uses remote Python 3, sudo, getent, runuser, and base64. Package installation requires confirmation.
- **Windows OpenSSH** — Setup uses Windows PowerShell. Administrator accounts may use a shared authorized keys file. Review the prompt carefully. Automatic key revocation is Unix-only. Windows support has not been verified on a live Windows server for this release.

## Local data

| Path | Contents |
| --- | --- |
| `~/.ssh/config` | OpenSSH aliases |
| `~/.ssh/ssh-key-setup-registry.tsv` | Saved connection profiles |
| `~/.ssh/ssh-key-manager/` | Metadata, status, activity history, and local backups |

The offline self-test uses a temporary directory. It checks local operations without contacting your servers.
