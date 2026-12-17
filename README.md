# SSH Key Manager

Manage SSH profiles, issue a separate key for each server, and verify that the server accepts the intended identity. Choose a terminal interface or a native macOS app. Both editions work with system OpenSSH and share the same local 4.x profile registry.

| Edition | For | Download | Source |
| --- | --- | --- | --- |
| **Classic 4.3.0** | Bash users on macOS, Linux and BSD | [Standalone script](https://github.com/clustev/setup-ssh-key/releases/download/v4.3.0/setup-ssh-key-v4.3.0.sh) · [Release notes](https://github.com/clustev/setup-ssh-key/releases/tag/v4.3.0) | [setup-ssh-key.sh](setup-ssh-key.sh) |
| **Swift 1.0.0** | Apple Silicon Macs running macOS 13 or later | [macOS app](https://github.com/clustev/setup-ssh-key/releases/download/swift-v1.0.0/SSH-Key-Manager-1.0.0-arm64.zip) · [Release notes](https://github.com/clustev/setup-ssh-key/releases/tag/swift-v1.0.0) | [Swift project](swift/) · [Source ZIP](https://github.com/clustev/setup-ssh-key/releases/download/swift-v1.0.0/SSH-Key-Manager-1.0.0-Swift.zip) |

## Classic · Terminal

Download the script and [SHA256SUMS](https://github.com/clustev/setup-ssh-key/releases/download/v4.3.0/SHA256SUMS) into the same folder. Run these commands there.

```bash
shasum -a 256 -c SHA256SUMS    # Linux: sha256sum -c SHA256SUMS
chmod +x setup-ssh-key-v4.3.0.sh
./setup-ssh-key-v4.3.0.sh --self-test
./setup-ssh-key-v4.3.0.sh
```

Navigate with **↑ / ↓**, **Enter**, and **Esc** or **Q**. Use **Manage servers → Diagnose connection** to investigate a single profile. Under **Tools**, audit shared keys locally or select accounts for guided migration.

Classic requires Bash, the OpenSSH client suite and standard Unix utilities. No local Python or build step is required. Optional permission repair on a remote Linux host uses Python 3 and sudo. Installing packages requires separate confirmation.

### CLI examples

These commands use the repository filename. Substitute the versioned filename if you downloaded a release.

```bash
# Preview a new profile without connecting or writing files
./setup-ssh-key.sh --dry-run --host app.example.com --user alice --alias app

# Install a dedicated key after reviewing the preview
./setup-ssh-key.sh --add --dedicated --host app.example.com --user alice --alias app

# Verify access, then connect with the saved alias
./setup-ssh-key.sh --check app
ssh app
```

| Command | Purpose |
| --- | --- |
| `--key-audit` | Compare local SHA-256 fingerprints, including copies under different filenames |
| `--migrate-keys` | Select profiles, check existing access and provision new identities |
| `--new-key app --dedicated` | Generate a new identity for one profile |
| `--list` or `--find TEXT` | Browse or search profiles |
| `--edit app` | Update connection details, alias and tags |
| `--dashboard both 5 10` | Run TCP and SSH checks with five workers and a ten-second timeout |
| `--diagnose app` or `--report app` | Investigate connection failures or save a redacted report |
| `--keys` | Manage local keys and the SSH agent |
| `--backups` | Compare and restore local settings |
| `--exchange` | Import or export profiles |
| `--remove app` | Remove only the local registry entry |
| `--delete app` | Choose which local and remote items to remove |
| `--help` | See all commands and exit codes |

## Swift · macOS

Download the app ZIP and [checksums](https://github.com/clustev/setup-ssh-key/releases/download/swift-v1.0.0/SSH-Key-Manager-1.0.0-SHA256SUMS.txt). Compare the app digest with the matching line in the checksum file.

```bash
shasum -a 256 SSH-Key-Manager-1.0.0-arm64.zip
```

Unzip the app and move **SSH Key Manager.app** to Applications. The app is ad hoc signed, without Developer ID or Apple notarization. Gatekeeper may restrict opening it. You can also build from the included source. The prebuilt app needs no Homebrew packages, Python or Xcode.

1. Choose **Add Server** or review an existing profile. New profiles default to **Automation** with dedicated Ed25519 keys, Apple Keychain protection and the system SSH agent.
2. Run **Test Automation Access**. A fresh, noninteractive SSH connection must authenticate with the assigned key and return the expected command output. Agent-free access and a narrow sudo check are reported separately.
3. Choose **Copy for Codex** or **Open in Terminal**. The app can close after setup. System SSH readiness does not guarantee network or filesystem permissions inside a specific Codex environment.

See the [Swift guide](swift/README.md) for connection modes, Keychain behavior, verification and recovery.

## Build and test from source

```bash
git clone https://github.com/clustev/setup-ssh-key.git
cd setup-ssh-key
./setup-ssh-key.sh --self-test

# On Apple Silicon with Apple Command Line Tools and a recent Swift compiler
./swift/test.sh
./swift/build.sh
```

The app is built at `swift/build/SSH Key Manager.app`. Swift tests use temporary keys, an isolated registry, and simulated SSH, Keychain and agent services. Classic self-tests run offline. Live Windows servers, Keychain prompts and access after a physical reboot require separate verification.

## Shared profiles and recovery

Both editions use `~/.ssh/config`, `~/.ssh/ssh-key-setup-registry.tsv`, `~/.ssh/keys/` and `~/.ssh/ssh-key-manager/`. Use one editor at a time. Backups cover local settings. They cannot restore deleted private keys or reverse remote changes.

- Verify new host fingerprints through a trusted channel. Keep a working session open during key rotation.
- A shared fingerprint describes the local registry. It does not prove which keys a server currently accepts.
- A failed setup may leave a new public key on the server. Classic exit code 3 indicates a partial update. Check access before retrying or revoking a previous key.
- Windows OpenSSH setup uses PowerShell. A shared administrator file may grant access to multiple accounts. Automatic public key removal is limited to supported Unix layouts.
- Profile exports contain hostnames, usernames and key paths. Review them before sharing. Never include private keys or passphrases in an [issue](https://github.com/clustev/setup-ssh-key/issues).
