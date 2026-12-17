# SSH Key Manager for Apple Silicon

Native macOS application for configuring system SSH access from Terminal, Codex and other clients. The release runs on Apple Silicon only. Deployment target macOS 13. Built and tested on macOS 27.3. No Homebrew, Python, background agent or app-specific SSH daemon is required.

## Getting started

1. Unzip the app and move it to Applications. This local build is ad hoc signed, without Developer ID or Apple notarization. Gatekeeper may restrict distribution. A trusted local build from the included source is also possible.
2. On launch, the app reads local SSH Key Manager 4.x profiles, metadata and key fingerprints. It queries the system agent and checks for app recovery entries. It does not initiate a network sweep.
3. For an existing profile choose **Review Automation Settings** and review the local diff. This keeps the current key. For shared keys use **Workspace → Create Dedicated Keys**. Review the selected accounts and keep an independent recovery session open.
4. For a new host, choose **Add Server** and enter its hostname and username. Verify the initial host fingerprint independently before trusting it. Automatic setup needs a working authentication method. A password or alternate login key can be selected in Advanced.
5. Check **Automation Readiness**. Use **Copy for Codex** to copy only the SSH alias and a short connection request. Confirm that the target Codex environment can access the host and the same SSH configuration.

## What is verified

Each readiness test invokes a fresh batch-mode SSH connection with strict host checking, control socket reuse disabled and agent forwarding off. A successful command must print SSH_OK and the accepted fingerprint must match the selected identity. An additional login without the agent checks whether an encrypted identity can be used without the current agent session. This tests access, not the contents of Apple's internal OpenSSH Keychain record.

The sudo test runs only /usr/bin/true via noninteractive sudo, ignoring cached authorization. It does not grant privileges or determine permission to run other commands. Windows and restricted accounts may report Limited. Network isolation, MFA, host changes, sleep, logout, Keychain locking or Codex permissions may interrupt access. Results expire after one hour. Recheck after network or configuration changes.

Keychain recovery entries use a separate app service. Automatic setup writes and reads back the random passphrase before creating an encrypted key. The app verifies unlocking, invokes the system ssh-add with --apple-use-keychain, and checks the agent. If the login agent or Keychain is unavailable, unlock your session or choose manual protection in Advanced. Passphrases are never intentional file, log, clipboard, environment or command-line data. The local OpenSSH prompt helper uses a private pipe for managed passphrases and a native dialog for interactive requests.

## Files and compatibility

- ~/.ssh/config — individual Host blocks. No global BatchMode or Host * rewrite.
- ~/.ssh/keys/ — generated key pairs. Existing files are never replaced automatically.
- ~/.ssh/ssh-key-setup-registry.tsv and ~/.ssh/ssh-key-manager/ — shared 4.x registry, metadata, backups, history and local readiness reports.
- Import JSON, CSV or TSV profile exports. Import preserves existing key paths and skips duplicate profile IDs. Use migration to provision dedicated keys. JSON exports contain usernames, paths and hosts, but no private key contents.
- Local rollback cannot undo a remote authorized_keys update. Review partial changes before retrying. Migration never deletes the old private key. Optional public key removal is separate, confirmed, and limited to supported Unix layouts. Windows administrator setup requires explicit permission to use the shared administrators file. Remote Unix hosts need a POSIX shell and standard utilities. Windows needs Windows PowerShell. No automated privileged repair.

## Build and tests

Building from source requires Apple Command Line Tools with a recent Swift compiler. The prebuilt app does not require developer tools.

    ./build.sh
    ./test.sh

The app is produced in build/SSH Key Manager.app. The test binary uses temporary keys, a temporary registry, fake transport, mock Keychain and mock SSH Agent. It invokes system ssh-keygen for disposable keys and ssh -G on a temporary configuration only. No test logs in to a server. Real OS Keychain prompts, live servers, privilege policies and access across a physical restart require independent verification on an authorized test machine.

