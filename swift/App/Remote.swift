// These scripts run on the remote host only.
let installUnix = #"""
  set -e
  umask 077

  if [ "$(uname -s)" = Linux ]; then
      if command -v getent >/dev/null 2>&1; then
          PASSWD_HOME=$(getent passwd "$(id -u)" | cut -d: -f6)
          [ -z "$PASSWD_HOME" ] || HOME="$PASSWD_HOME"
      fi
  fi
  case "$HOME" in /*) ;; *) echo 'Invalid account home' >&2; exit 1 ;; esac
  [ -d "$HOME" ] || { echo 'Account home does not exist' >&2; exit 1; }
  SSH_DIR="$HOME/.ssh"
  AUTH_KEYS="$SSH_DIR/authorized_keys"

  [ ! -L "$SSH_DIR" ] || { echo '.ssh is a symlink; refusing to edit' >&2; exit 1; }
  mkdir -p "$SSH_DIR"
  [ -O "$SSH_DIR" ] || { echo '.ssh is not owned by login account' >&2; exit 43; }
  chmod 700 "$SSH_DIR"
  [ ! -L "$AUTH_KEYS" ] || { echo "authorized_keys is a symlink; refusing to edit" >&2; exit 1; }
  [ ! -e "$AUTH_KEYS" ] || [ -f "$AUTH_KEYS" ] || { echo 'authorized_keys is not a regular file' >&2; exit 1; }
  if [ -e "$AUTH_KEYS" ]; then
      [ -O "$AUTH_KEYS" ] || { echo 'authorized_keys is not owned by login account' >&2; exit 43; }
      links=$(stat -c %h "$AUTH_KEYS" 2>/dev/null || stat -f %l "$AUTH_KEYS" 2>/dev/null || true)
      [ "$links" = 1 ] || { echo 'Cannot verify single-link authorized_keys; refusing to edit' >&2; exit 1; }
  else
      (set -C; : > "$AUTH_KEYS") || exit 1
  fi
  chmod 600 "$AUTH_KEYS"

  KEY_TYPE='KTYPE'
  KEY_DATA='KDATA'
  KEY_COMMENT='ssh-key-manager'

  # Ignore comment lines; a key can be preceded by authorized_keys options.
  scan_rc=0
  awk -v type="$KEY_TYPE" -v blob="$KEY_DATA" '
      /^[[:space:]]*#/ { next }
      {
          # Tokenize authorized_keys fields, respecting quoted options such as
          # command="echo ssh-ed25519 AAA..." and backslash escapes in quotes.
          n=0; field=""; quoted=0; escaped=0
          fields[1]=""; fields[2]=""; fields[3]=""
          for (i=1; i<=length($0); i++) {
              c=substr($0,i,1)
              if (escaped) { field=field c; escaped=0; continue }
              if (c=="\\" && quoted) { field=field c; escaped=1; continue }
              if (c=="\"") quoted=!quoted
              if (!quoted && (c==" " || c=="\t")) {
                  if (length(field)) { fields[++n]=field; field=""; if (n==3 || (n==2 && fields[1]==type)) break }
              } else field=field c
          }
          if (length(field)) fields[++n]=field
          if (quoted) {bad=1; next}
          if ((n>=2 && fields[1]==type && fields[2]==blob) ||
              (n>=3 && fields[2]==type && fields[3]==blob)) found=1
      }
      END { exit (bad ? 2 : (found ? 0 : 10)) }
  ' "$AUTH_KEYS" || scan_rc=$?
  [ "$scan_rc" = 0 ] || [ "$scan_rc" = 10 ] || { echo 'Cannot parse authorized_keys safely' >&2; exit 1; }
  if [ "$scan_rc" = 0 ]; then
      echo "Key already installed. No duplicate added."
  else
      TMP_AUTH=$(mktemp "$SSH_DIR/.authorized_keys.tmp.XXXXXXXX")
      trap 'rm -f "$TMP_AUTH"' EXIT HUP INT TERM
      cat "$AUTH_KEYS" > "$TMP_AUTH"
      # A file without trailing LF must be separated from the appended key.
      if [ -s "$AUTH_KEYS" ] && [ "$(tail -c 1 "$AUTH_KEYS" | od -An -tu1 | tr -d '[:space:]')" != 10 ]; then
          printf '\n' >> "$TMP_AUTH"
      fi
      printf '%s %s %s\n' "$KEY_TYPE" "$KEY_DATA" "$KEY_COMMENT" >> "$TMP_AUTH"
      chmod 600 "$TMP_AUTH"
      BACKUP=$(mktemp "$AUTH_KEYS.bak.XXXXXXXX")
      cp -p "$AUTH_KEYS" "$BACKUP"
      chmod 600 "$BACKUP"
      mv -f "$TMP_AUTH" "$AUTH_KEYS"
      trap - EXIT HUP INT TERM
      echo "Key added atomically. Backup: $BACKUP"
  fi

  # Repair final file/directory permissions and SELinux labels even for existing keys.
  chmod 700 "$SSH_DIR"
  chmod 600 "$AUTH_KEYS"
  if [ "$(uname -s)" = Linux ]; then
      if [ "${SSH_SETUP_PRIVILEGED:-0}" != 1 ] && command -v getenforce >/dev/null 2>&1 && [ "$(getenforce 2>/dev/null || echo Unknown)" != Disabled ]; then
          if command -v restorecon >/dev/null 2>&1; then
              if ! restorecon -v "$SSH_DIR" "$AUTH_KEYS"; then
                  echo '⚠ restorecon could not repair SELinux context; verification required with sudo.' >&2
                  exit 42
              fi
          else
              echo '⚠ SELinux enabled but restorecon not found.' >&2
          fi
          if command -v matchpathcon >/dev/null 2>&1; then
              matchpathcon -V "$SSH_DIR" "$AUTH_KEYS" || { echo '⚠ SELinux context differs from policy.' >&2; exit 42; }
          fi
      fi
      # Flush data and rename metadata to persistent storage. This cannot protect
      # against an external boot-time overwrite, a rollback, or a volatile mount.
      if sync -f "$SSH_DIR" 2>/dev/null; then
          echo '✅ Write synced to disk.'
      else
          sync || { echo '❌ Could not sync write.' >&2; exit 1; }
          echo '✅ Completed sync (compatible mode).'
      fi
      stat -c 'authorized_keys after write: inode=%i size=%s mtime=%y' "$AUTH_KEYS" || true
  fi

  """# + "\n"
let auditUnix = #"""
  set -e
  [ "$(uname -s)" = Linux ] || { echo 'Audit requires Linux.'; exit 1; }
  user=$(id -un)
  uid=$(id -u)
  blocked=0
  printf '\n=== Linux: before changing keys ===\n'
  printf 'Account: %s (uid=%s), HOME=%s\n' "$user" "$uid" "$HOME"
  if command -v getent >/dev/null 2>&1; then
      passwd_home=$(getent passwd "$uid" | awk -F: 'NR==1 {print $6}')
      if [ -n "$passwd_home" ] && [ "$passwd_home" != "$HOME" ]; then
          printf '⚠ HOME differs from passwd home; using %s (as sshd).\n' "$passwd_home"
          HOME="$passwd_home"
      fi
  fi
  case "$HOME" in /*) ;; *) echo '❌ Invalid home.'; exit 1 ;; esac
  ssh_dir="$HOME/.ssh"
  auth="$ssh_dir/authorized_keys"
  [ -d "$HOME" ] || { echo '⚠ HOME missing; home directory configuration required.'; blocked=1; }
  for path in "$HOME" "$ssh_dir" "$auth"; do
      if [ -e "$path" ] || [ -L "$path" ]; then
          ls -ld -- "$path" || true
      fi
  done
  if [ -L "$ssh_dir" ] || [ -L "$auth" ]; then
      echo '⚠ .ssh or authorized_keys is symlink; automatic writes disabled (check the actual storage for).'
      blocked=1
  fi
  if [ -f "$auth" ]; then
      stat -c 'authorized_keys: inode=%i size=%s mtime=%y' "$auth" || true
      if command -v ssh-keygen >/dev/null 2>&1; then
          if ssh-keygen -l -E sha256 -f "$auth" 2>/dev/null | awk -v fp="$EXPECTED_FP" '$2==fp {found=1} END {exit !found}'; then
              echo '✅ Selected key already present.'
          else
              echo '⚠ Selected fingerprint in existing authorized_keys not found (or file could not be parsed).'
          fi
      fi
  else
      echo '⚠ authorized_keys missing before update.'
  fi
  if command -v findmnt >/dev/null 2>&1; then
      path="$auth"
      [ -e "$path" ] || path="$ssh_dir"
      [ -e "$path" ] || path="$HOME"
      if [ -e "$path" ]; then
          echo 'Key filesystem:'
          findmnt -n -T "$path" -o TARGET,SOURCE,FSTYPE || true
          fs=$(findmnt -n -T "$path" -o FSTYPE 2>/dev/null || true)
          opts=$(findmnt -n -T "$path" -o OPTIONS 2>/dev/null || true)
          case "$fs" in
              tmpfs|ramfs) echo '❌ Keys stored in RAM: will not survive a reboot. Use persistent storage.'; blocked=1 ;;
              overlay|aufs) echo '⚠ Overlay: persistence of upper layer is not guaranteed. Check the image or container settings.' ;;
              nfs|nfs4|cifs|autofs) echo '⚠ Network or automounted mount: check availability of home at startup sshd.' ;;
          esac
          case ",$opts," in *,ro,*) echo '❌ Filesystem read-only.'; blocked=1 ;; esac
      fi
  else
      echo '⚠ findmnt missing. Storage type not verified.'
  fi
  if command -v getenforce >/dev/null 2>&1; then
      printf 'SELinux: %s\n' "$(getenforce 2>/dev/null || echo Unknown)"
      [ ! -e "$ssh_dir" ] || ls -Zd -- "$ssh_dir" || true
      [ ! -e "$auth" ] || ls -Zd -- "$auth" || true
      if command -v matchpathcon >/dev/null 2>&1 && [ -f "$auth" ]; then
          matchpathcon -V "$ssh_dir" "$auth" 2>&1 || true
      fi
  fi
  # sshd -T normally requires root and host keys. Do not sudo or change config.
  sshd_bin=$(command -v sshd 2>/dev/null || true)
  [ -n "$sshd_bin" ] || { [ ! -x /usr/sbin/sshd ] || sshd_bin=/usr/sbin/sshd; }
  if [ -n "$sshd_bin" ] && [ -n "${SSH_CONNECTION:-}" ]; then
      # SSH_CONNECTION is supplied by sshd: source IP/port, destination IP/port.
      set -- $SSH_CONNECTION
      if [ "$#" -eq 4 ]; then
          client_host="$1"
          if command -v getent >/dev/null 2>&1; then
              resolved=$(getent hosts "$1" 2>/dev/null | awk 'NR==1 {print $2}' || true)
              [ -z "$resolved" ] || client_host="$resolved"
          fi
          effective=$("$sshd_bin" -T -C "user=$user,host=$client_host,addr=$1,laddr=$3,lport=$4" 2>/dev/null || true)
          if [ -n "$effective" ]; then
              echo 'Settings sshd on disk (sshd -T; Match Host depends on DNS):'
              printf '%s\n' "$effective" | awk '$1 ~ /^(authorizedkeysfile|authorizedkeyscommand|pubkeyauthentication|permitrootlogin|strictmodes|authenticationmethods)$/ {print "  " $0}'
              paths=$(printf '%s\n' "$effective" | awk '$1=="authorizedkeysfile" {$1=""; print; exit}')
              if [ -n "$paths" ]; then
                  standard=0
                  set -f
                  for item in $paths; do
                      case "$item" in .ssh/authorized_keys|%h/.ssh/authorized_keys|"$auth") standard=1 ;; esac
                  done
                  set +f
                  if [ "$standard" -ne 1 ]; then
                      echo '⚠ sshd -T does not show the default path authorized_keys. Check the active configuration/Match/AuthorizedKeysCommand.'
                      # No automated edits to custom or centrally managed paths.
                      blocked=1
                  fi
              fi
          else
              echo '⚠ sshd -T unavailable. Check permissions and configuration.'
          fi
      fi
  fi
  if command -v cloud-init >/dev/null 2>&1; then
      echo 'Detected cloud-init. Installation alone does not imply key replacement; check datasource/boot scripts.'
  fi
  if [ "$MODE" = report ] && command -v journalctl >/dev/null 2>&1; then
      echo 'Recent messages from sshd for this boot (if logs are available):'
      journalctl -b -u sshd -u ssh --no-pager -n 25 2>/dev/null || true
  fi
  if [ "$MODE" = install ] && [ "$blocked" -ne 0 ]; then
      echo '❌ Write stopped. Fix the storage or configuration issues first.'
      exit 1
  fi
  """# + "\n"
let installWindows = #"""
  $ErrorActionPreference = 'Stop'
  try {
      $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
      $system = New-Object Security.Principal.SecurityIdentifier('S-1-5-18')
      $admins = New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')
      if ($mode -eq 'admin') {
          $path = Join-Path $env:ProgramData 'ssh\administrators_authorized_keys'
          $owner = $admins
          $allowed = @($system, $admins)
      } else {
          $dir = Join-Path $env:USERPROFILE '.ssh'
          if (Test-Path -LiteralPath $dir) {
              $item = Get-Item -LiteralPath $dir -Force
              if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Refusing to edit a non-directory or reparse-point .ssh' }
          }
          [void][IO.Directory]::CreateDirectory($dir)
          $path = Join-Path $dir 'authorized_keys'
          $owner = $identity.User
          $allowed = @($system, $admins, $owner)
      }
      function Protect-KeyFile([string]$file) {
          $acl = New-Object Security.AccessControl.FileSecurity
          $acl.SetOwner($owner)
          $acl.SetAccessRuleProtection($true, $false)
          foreach ($sid in $allowed) {
              $rule = New-Object Security.AccessControl.FileSystemAccessRule($sid, 'FullControl', 'Allow')
              $acl.AddAccessRule($rule)
          }
          Set-Acl -LiteralPath $file -AclObject $acl
      }
      if (Test-Path -LiteralPath $path) {
          if ((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Refusing to edit a reparse point' }
          $old = [IO.File]::ReadAllBytes($path)
          $text = [Text.Encoding]::UTF8.GetString($old)
          if ($text.StartsWith([string][char]0xFEFF) -or $text.Contains([string][char]0)) { throw 'Unsupported authorized_keys encoding; convert to UTF-8 without BOM manually' }
          $parts = $key.Split(' ')
          $pattern = '^\s*(?:(?:[^\s"]|"(?:[^"\\]|\\.)*")+\s+)?' + [regex]::Escape($parts[0]) + '\s+' + [regex]::Escape($parts[1]) + '(?:\s|$)'
          if (($text -split '\r?\n') | Where-Object { $_ -notmatch '^\s*#' -and $_ -cmatch $pattern }) {
              Protect-KeyFile $path
              Write-Output "Key already present: $path"
              exit 0
          }
          $backup = $path + '.bak.' + [guid]::NewGuid().ToString('N')
          [IO.File]::WriteAllBytes($backup, $old)
          Protect-KeyFile $backup
          Write-Output "Backup: $backup"
      } else { $old = [byte[]]@() }
      $tmp = $path + '.tmp.' + [guid]::NewGuid().ToString('N')
      try {
          [IO.File]::WriteAllBytes($tmp, $old)
          Protect-KeyFile $tmp
          $prefix = if ($old.Length -gt 0 -and $old[$old.Length-1] -ne 10) { "`r`n" } else { '' }
          [IO.File]::AppendAllText($tmp, $prefix + $key + "`r`n", (New-Object Text.UTF8Encoding($false)))
          if ([IO.File]::Exists($path)) {
              [IO.File]::Replace($tmp, $path, $null)
          } else { [IO.File]::Move($tmp, $path) }
          Protect-KeyFile $path
          Write-Output "Key installed: $path"
      } finally { if ([IO.File]::Exists($tmp)) { [IO.File]::Delete($tmp) } }
  } catch { [Console]::Error.WriteLine($_.ToString()); exit 1 }
  """# + "\n"
let removeUnix = #"""
  set -eu
  umask 077
  uid=$(id -u)
  if command -v getent >/dev/null 2>&1; then
      actual=$(getent passwd "$uid" | cut -d: -f6)
      [ -n "$actual" ] && HOME="$actual"
  fi
  case "$HOME" in /*) ;; *) exit 1 ;; esac
  dir="$HOME/.ssh"
  file="$dir/authorized_keys"
  [ -d "$dir" ] && [ ! -L "$dir" ] && [ -f "$file" ] && [ ! -L "$file" ] || exit 1
  case "$(uname -s)" in
      Linux) info(){ stat -c '%u %a %h' "$1"; } ;;
      Darwin|*BSD) info(){ stat -f '%u %Lp %l' "$1"; } ;;
      *) exit 1 ;;
  esac
  set -- $(info "$dir")
  [ "$1" = "$uid" ] && [ "$2" = 700 ] || exit 1
  set -- $(info "$file")
  [ "$1" = "$uid" ] && [ "$2" = 600 ] && [ "$3" = 1 ] || exit 1
  backup=$(mktemp "$file.bak.XXXXXXXX")
  cp -p "$file" "$backup"
  tmp=$(mktemp "$dir/.revoke.XXXXXXXX")
  trap 'rm -f "$tmp"' EXIT
  trap 'exit 1' HUP TERM INT
  awk -v old="$old" -v keep="$keep" '
      $1~/^(ssh-|ecdsa-|sk-)/ && $2==old {n++;next}
      $1~/^(ssh-|ecdsa-|sk-)/ && $2==keep {ok=1}
      {print}
      END{if(n!=1 || (keep!="" && !ok))exit 1}
  ' "$backup" > "$tmp" || { echo 'Ambiguous entry or missing new key. Nothing changed.' >&2; exit 1; }
  [ ! -L "$dir" ] && [ ! -L "$file" ] && cmp -s "$backup" "$file" || exit 1
  mv -f "$tmp" "$file"
  echo "Key revoked. Backup: $backup"
  """# + "\n"
