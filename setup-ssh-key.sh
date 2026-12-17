#!/bin/bash
set -e
set -o pipefail
umask 077

VERSION="4.3.0"
# Public exit codes: operation, usage, partial, busy, local transaction,
# dependency, interrupted, terminated. Transport-specific codes stay internal.
RC_ERROR=1 RC_USAGE=2 RC_PARTIAL=3 RC_BUSY=4 RC_STORE=5 RC_DEP=6 RC_INT=130 RC_TERM=143
REGISTRY="$HOME/.ssh/ssh-key-setup-registry.tsv"

say() { printf '%s\n' "$*"; }

hostkey_target() {
    if [ "$PORT" = "22" ]; then
        printf '%s\n' "$HOST"
    else
        printf '[%s]:%s\n' "$HOST" "$PORT"
    fi
}

hostkey_fingerprint_from_line() {
    local line="$1" tmp
    tmp=$(mktemp "${TMPDIR:-/tmp}/ssh-hostkey.XXXXXX")
    printf '%s\n' "$line" > "$tmp"
    ssh-keygen -lf "$tmp" 2>/dev/null | awk '{print $2 " (" $4 ")"}'
    rm -f "$tmp"
}

hostkey_candidates() {
    local primary="$1" ips="" ip candidate
    printf '%s\n' "$primary"

    # OpenSSH's CheckHostIP can reject an IP entry even when the script was
    # given a DNS name. Look up the same resolved addresses and inspect their
    # known_hosts entries too.
    if command -v dscacheutil >/dev/null 2>&1; then
        ips=$({ dscacheutil -q host -a name "$HOST" 2>/dev/null || true; } | awk '$1 == "ip_address:" || $1 == "ipv6_address:" {print $2}')
    elif command -v getent >/dev/null 2>&1; then
        ips=$({ getent ahosts "$HOST" 2>/dev/null || true; } | awk '{print $1}')
    elif command -v host >/dev/null 2>&1; then
        ips=$({ host "$HOST" 2>/dev/null || true; } | awk '$2 == "has" && $3 == "address" {print $4} $2 == "has" && $3 == "IPv6" && $4 == "address" {print $5}')
    fi

    while IFS= read -r ip; do
        [ -n "$ip" ] || continue
        [[ "$ip" != *[!0-9A-Fa-f:.]* ]] || continue
        if [ "$PORT" = "22" ]; then candidate="$ip"; else candidate="[$ip]:$PORT"; fi
        printf '%s\n' "$candidate"
    done <<< "$ips"
}

check_changed_host_key() {
    local known_hosts="$HOME/.ssh/known_hosts"
    local target targets candidate candidate_old old_lines new_lines new_line old_fp new_fp answer backup
    local HOSTKEY_STALE_TARGETS=""
    local changed=0 old_line old_type old_data current_same_type known_match

    [ -f "$known_hosts" ] || return 0
    command -v ssh-keyscan >/dev/null 2>&1 || return 0

    target=$(hostkey_target)
    targets=$(hostkey_candidates "$target" | awk 'NF && !seen[$0]++')
    old_lines=""
    HOSTKEY_STALE_TARGETS=""
    while IFS= read -r candidate; do
        [ -n "$candidate" ] || continue
        candidate_old=$({ ssh-keygen -F "$candidate" -f "$known_hosts" 2>/dev/null || true; } | awk '!/^#/ && NF >= 3')
        [ -n "$candidate_old" ] || continue
        HOSTKEY_STALE_TARGETS="${HOSTKEY_STALE_TARGETS}${HOSTKEY_STALE_TARGETS:+$'\n'}$candidate"
        old_lines="${old_lines}${old_lines:+$'\n'}$candidate_old"
    done <<< "$targets"
    old_lines=$(printf '%s\n' "$old_lines" | awk 'NF && !seen[$0]++')
    [ -n "$old_lines" ] || return 0

    # ssh-keyscan is unauthenticated. Its keys are only used to detect and
    # display a change before the user explicitly approves replacing entries.
    new_lines=$( { ssh-keyscan -T 5 -p "$PORT" "$HOST" 2>/dev/null || true; } | awk 'NF >= 3')
    [ -n "$new_lines" ] || return 0

    # Compare each known_hosts target independently. A matching hostname
    # entry must not hide a stale CheckHostIP entry for one resolved address.
    local target_match
    while IFS= read -r candidate; do
        [ -n "$candidate" ] || continue
        candidate_old=$({ ssh-keygen -F "$candidate" -f "$known_hosts" 2>/dev/null || true; } | awk '!/^#/ && NF >= 3')
        target_match=0
        while IFS= read -r old_line; do
            [ -n "$old_line" ] || continue
            old_type=$(printf '%s\n' "$old_line" | awk '{print $2}')
            old_data=$(printf '%s\n' "$old_line" | awk '{print $3}')
            known_match=$(printf '%s\n' "$new_lines" | awk -v t="$old_type" -v d="$old_data" '$2 == t && $3 == d {found=1} END {print found+0}')
            [ "$known_match" -eq 1 ] && target_match=1

            current_same_type=$(printf '%s\n' "$new_lines" | awk -v t="$old_type" '$2 == t {print $3}')
            if [ -n "$current_same_type" ] && ! printf '%s\n' "$current_same_type" | grep -Fqx "$old_data"; then
                changed=1
            fi
        done <<< "$candidate_old"
        [ "$target_match" -eq 1 ] || changed=1
    done <<< "$HOSTKEY_STALE_TARGETS"
    [ "$changed" -eq 1 ] || return 0

    echo
    say "⚠️  Warning: host key mismatch for hostname or IP."
    say "    Server: $HOST:$PORT"
    say "    This can happen after an OS reinstall/sshd, but may also indicate MITM-attack."
    echo
    say "Saved fingerprint in known_hosts:"
    while IFS= read -r new_line; do
        [ -n "$new_line" ] || continue
        old_fp=$(hostkey_fingerprint_from_line "$new_line")
        [ -n "$old_fp" ] && say "  OLD: $old_fp"
    done <<< "$old_lines"

    say "Fingerprint, currently presented by the server:"
    while IFS= read -r new_line; do
        [ -n "$new_line" ] || continue
        new_fp=$(hostkey_fingerprint_from_line "$new_line")
        [ -n "$new_fp" ] && say "  NEW: $new_fp"
    done <<< "$new_lines"

    say "Entries kept. Verify the fingerprint through a trusted channel."

    say "Automatic cleanup of known_hosts is disabled. Verify each address with the administrator."
    exit 1

}

file_sha256() {
    if command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | awk '{print $1}'
    elif command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    else
        cksum "$1" | awk '{print $1":"$2}'
    fi
}

pub_fingerprint() {
    local tmp
    tmp=$(mktemp "${TMPDIR:-/tmp}/ssh-pub.XXXXXX")
    printf '%s\n' "$1" > "$tmp"
    ssh-keygen -lf "$tmp" 2>/dev/null | awk '{print $2}'
    rm -f "$tmp"
}

normalize_pub_body() {
    awk 'NF >= 2 { print $1 " " $2; exit }' "$1"
}

# Backups are generated next to the original, not in /tmp.
make_backup() {
    local source="$1" backup
    backup=$(mktemp "${source}.bak.XXXXXXXX") || return 1
    if ! cp -p "$source" "$backup"; then
        rm -f "$backup"
        return 1
    fi
    chmod 600 "$backup" || return 1
    printf '%s\n' "$backup"
}

fail() { printf '❌ %s\n' "$*" >&2; exit 1; }

# Ubuntu 18.04+ and Rocky Linux 9 provide Bash and the standard Unix tools.
# OpenSSH client utilities are packaged separately on both distributions.
local_os_id() {
    if [ -r /etc/os-release ]; then
        . /etc/os-release
        printf '%s' "${ID:-linux}"
    else
        uname -s 2>/dev/null | tr '[:upper:]' '[:lower:]'
    fi
}

check_local_requirements() {
    local mode="$1" group cmd missing needed
    for group in tools ssh; do
        missing=""
        if [ "$group" = tools ]; then
            needed="awk grep sed tr mktemp chmod mkdir cp mv cmp diff id hostname"
            case "$mode" in add|new-key|rotate) needed="$needed base64" ;; esac
        else
            case "$mode" in
                add|new-key|rotate) needed="ssh ssh-keygen ssh-agent ssh-add ssh-keyscan" ;;
                keys) needed="ssh-keygen ssh-add" ;;
                list|remove|history|export|find|backups|tui) continue ;;
                *) needed="ssh ssh-keygen" ;;
            esac
        fi
        for cmd in $needed; do command -v "$cmd" >/dev/null || missing="$missing $cmd"; done
        [ -n "$missing" ] || continue
        say "Missing commands:$missing" >&2
        [ "$mode" != dry-run ] || return 6
        install_local "$group" "Missing commands$missing" || return 6
        for cmd in $needed; do command -v "$cmd" >/dev/null || { say "Command not found $cmd" >&2; return 6; }; done
    done
    return 0
}

system_fips_enabled() {
    if [ -r /proc/sys/crypto/fips_enabled ] && [ "$(cat /proc/sys/crypto/fips_enabled 2>/dev/null)" = 1 ]; then
        return 0
    fi
    if command -v fips-mode-setup >/dev/null 2>&1 &&
       fips-mode-setup --check 2>/dev/null | grep -qi 'FIPS mode is enabled'; then
        return 0
    fi
    return 1
}

# Input values are passed to both SSH and ssh_config: reject control characters,
# pattern syntax and option-like names before touching local or remote files.
validate_connection() {
    [[ -n "$HOST" && "$HOST" != -* && "$HOST" != *[!a-zA-Z0-9._:-]* ]] || fail "Invalid IP/hostname: $HOST"
    local account_re='^[a-zA-Z0-9_.][a-zA-Z0-9_.-]*$'
    local domain_re='^[a-zA-Z0-9_.][a-zA-Z0-9_.-]*\\[a-zA-Z0-9_.][a-zA-Z0-9_.-]*$'
    local upn_re='^[a-zA-Z0-9_.][a-zA-Z0-9_.-]*@[a-zA-Z0-9_.][a-zA-Z0-9_.-]*$'
    [[ "$USERNAME" =~ $account_re || "$USERNAME" =~ $domain_re || "$USERNAME" =~ $upn_re ]] || fail "Invalid username (expected user, DOMAIN\\user or user@domain)."
    [[ "$PORT" =~ ^[1-9][0-9]{0,4}$ ]] || fail "Port must be a number from 1 to 65535."
    (( 10#$PORT <= 65535 )) || fail "Port out of range 1–65535."
    return 0
}

validate_alias() {
    [[ -n "$ALIAS" && ! "$ALIAS" =~ ^[0-9]+$ && "$ALIAS" != -* && "$ALIAS" != *[!a-zA-Z0-9._:-]* ]] || fail "Invalid SSH alias: $ALIAS"
}

# ssh_config uses double quotes, not shell escaping. Avoid % tokens and
# config injection; support normal absolute paths with spaces.
config_quoted_key() {
    local value="$KEY"
    [[ "$value" != *%* && "$value" != *$'\n'* && "$value" != *$'\r'* ]] || fail "Key path cannot contain %, CR or a newline for ssh_config."
    value=${value//\\/\\\\}
    value=${value//\"/\\\"}
    printf '"%s"' "$value"
}

# Non-destructive config edit: only exact, single-pattern Host blocks.
# Existing unknown directives (ProxyJump, ForwardAgent, etc.) are untouched.
# Multiple occurrences and shared Host patterns must be edited manually.
config_alias_occurrences() {
    awk -v a="$ALIAS" '
        /^[[:space:]]*#/ { next }
        tolower($0) ~ /^[[:space:]]*host([[:space:]]|=)/ {
            line = $0
            sub(/^[[:space:]]*[Hh][Oo][Ss][Tt][[:space:]]*=[[:space:]]*/, "Host ", line)
            sub(/^[[:space:]]+/, "", line)
            sub(/[[:space:]]+#.*/, "", line)
            gsub(/"/, "", line); sub(/[[:space:]]+$/, "", line); n = split(line, fields, /[[:space:]]+/)
            for (i = 2; i <= n; i++) {
                if (tolower(fields[i]) == tolower(a)) {
                    if (n == 2) single++
                    else shared++
                }
            }
        }
        END { print single + 0, shared + 0 }
    ' "$CONFIG"
}

# ssh -G resolves Includes and Host/Match precedence; validates more than syntax.
validate_config_candidate() {
    local candidate="$1" effective host user port only ids host_lc want_lc
    effective=$(ssh -G -F "$candidate" "$ALIAS" 2>/dev/null) || return 1
    host=$(printf '%s\n' "$effective" | awk 'tolower($1)=="hostname" {print $2; exit}')
    user=$(printf '%s\n' "$effective" | awk 'tolower($1)=="user" {print $2; exit}')
    port=$(printf '%s\n' "$effective" | awk 'tolower($1)=="port" {print $2; exit}')
    only=$(printf '%s\n' "$effective" | awk 'tolower($1)=="identitiesonly" {print $2; exit}')
    ids=$(printf '%s\n' "$effective" | awk 'tolower($1)=="identityfile" {sub(/^[^[:space:]]+[[:space:]]+/, ""); print}')
    host_lc=$(printf '%s' "$host" | LC_ALL=C tr '[:upper:]' '[:lower:]')
    want_lc=$(printf '%s' "$HOST" | LC_ALL=C tr '[:upper:]' '[:lower:]')
    [[ "$host_lc" = "$want_lc" && "$user" = "$USERNAME" && "$port" = "$PORT" && "$only" = yes ]] || return 1
    printf '%s\n' "$ids" | grep -Fqx -- "$KEY" || return 1
    if [ "$(printf '%s\n' "$ids" | grep -c . || true)" -gt 1 ]; then
        say "⚠️  Effective configuration contains additional IdentityFile."
        say "    Possible source Host *, Include or Match. Check the configuration manually."
        return 1
    fi
}

# Check which key the server ACCEPTED, not merely whether public-key login succeeded.
# -E stores local SSH diagnostics; ControlPath=none prevents reuse of another session.
accepted_identity() {
    awk '/Server accepts key:/ {line=$0; pending=($0 ~ /pkalg /); next}
         pending && /input_userauth_pk_ok: fp SHA256:/ {line=$0; pending=0}
         END {print line}' "$1"
}

profile_destination() {
    local idx="$1" alias cfg
    alias="${REG_ALIASES[idx]}"
    [ -n "$alias" ] || return 0
    [[ "$alias" != -* && "$alias" != *[!a-zA-Z0-9._:-]* ]] || return 1
    cfg=$(ssh -G "$alias" 2>/dev/null) || return 1
    if [ "$(printf '%s\n' "$cfg" | awk '$1=="hostname"{print $2}')" != "$host" ] ||
       [ "$(printf '%s\n' "$cfg" | awk '$1=="port"{print $2}')" != "$port" ] ||
       [ "$(printf '%s\n' "$cfg" | awk '$1=="user"{print $2}')" != "$user" ] ||
       ! printf '%s\n' "$cfg" | grep -Fxq "identityfile $key"; then
        say "Settings for alias $alias differ from the registry. Check ssh -G." >&2
        return 1
    fi
    host="$alias"
}
verify_selected_key() {
    local host="$1" port="$2" user="$3" key="$4" expected_fp="$5" log last_accepted rc=0
    LAST_VERIFY_LOG=""; LAST_VERIFY_RC=1
    log=$(mktemp "${TMPDIR:-/tmp}/ssh-key-verify.XXXXXXXX") || return 1
    chmod 600 "$log"
    ssh -n -T -vv -E "$log" -i "$key" -p "$port" \
        -o BatchMode=yes \
        -o PasswordAuthentication=no \
        -o KbdInteractiveAuthentication=no \
        -o PreferredAuthentications=publickey \
        -o IdentitiesOnly=yes \
        -o CertificateFile=none \
        -o FingerprintHash=sha256 \
        -o ControlMaster=no -o ControlPath=none -o StrictHostKeyChecking=yes \
        -o IdentityAgent="${SSH_AUTH_SOCK:-none}" \
        -o ConnectTimeout="${SKM_TIMEOUT:-10}" \
        -l "$user" "$host" 'echo SSH_KEY_OK' || rc=$?
    # A previously accepted identity may fail signing. The last accepted key
    # must be ours, otherwise a different configured identity could log in.
    last_accepted=$(accepted_identity "$log")
    if [ "$rc" -eq 0 ] && [ -n "$last_accepted" ] && [[ "$last_accepted" == *"$expected_fp"* ]]; then
        rm -f "$log"
        return 0
    fi
    LAST_VERIFY_LOG="$log"
    LAST_VERIFY_RC="$rc"
    if [ "$rc" = 0 ]; then
        say "SSH succeeded but the key could not be verified."
    elif grep -Eqi 'read_passphrase|signing failed|passphrase|agent refused' "$log"; then
        say "Unable to unlock the key. Add it to the agent with ssh-add."
    fi
    say "❌ Could not verify authentication with key: $expected_fp"
    say "   The SSH client did not report key acceptance (or login failed)."
    say "   Diagnostics ssh saved: $log"
    return 1
}

# Read-only Linux audit. Never print key contents or change sshd/boot services.
linux_audit_payload() {
    local mode="$1" fp="$2"
    [[ "$mode" = install || "$mode" = report ]] || return 1
    [[ "$fp" =~ ^SHA256:[A-Za-z0-9+/=]+$ ]] || return 1
    printf "MODE='%s'\nEXPECTED_FP='%s'\n" "$mode" "$fp"
    cat <<'LINUX_AUDIT'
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
LINUX_AUDIT
}

# ========== Registry and terminal manager (Bash 3.2+; Ubuntu and Rocky supported) ==========
read_registry() {
    local host port user key alias
    REG_HOSTS=(); REG_PORTS=(); REG_USERS=(); REG_KEYS=(); REG_ALIASES=()
    [ ! -L "$REGISTRY" ] || { say "⚠️  Registry is a symlink, automatic management disabled."; return 1; }
    [ -f "$REGISTRY" ] || return 0
    while IFS=$'\t' read -r host port user key alias || [ -n "$host" ]; do
        [ -n "$host" ] || continue
        REG_HOSTS[${#REG_HOSTS[@]}]="$host"
        REG_PORTS[${#REG_PORTS[@]}]="$port"
        REG_USERS[${#REG_USERS[@]}]="$user"
        REG_KEYS[${#REG_KEYS[@]}]="$key"
        REG_ALIASES[${#REG_ALIASES[@]}]="$alias"
    done < "$REGISTRY"
}

select_registry_target() {
    local target="$1" i count=0
    SELECTED_INDEX=-1
    read_registry || return 1
    if [[ "$target" =~ ^[0-9]+$ ]]; then
        for i in "${REG_ALIASES[@]}"; do
            [ "$i" != "$target" ] || { say "Numeric alias. Use user@host:port." >&2; return 1; }
        done
    fi
    if [[ "$target" =~ ^[0-9]{1,9}$ ]] && [ "$target" -ge 1 ] && [ "$target" -le "${#REG_HOSTS[@]}" ]; then
        SELECTED_INDEX=$((10#$target-1))
        return 0
    fi
    for ((i=0;i<${#REG_HOSTS[@]};i++)); do
        if [ "${REG_ALIASES[i]}" = "$target" ] && [ -n "$target" ] ||
           [ "${REG_HOSTS[i]}" = "$target" ] ||
           [ "${REG_USERS[i]}@${REG_HOSTS[i]}:${REG_PORTS[i]}" = "$target" ]; then
            SELECTED_INDEX=$i
            count=$((count+1))
        fi
    done
    if [ "$count" -eq 1 ]; then return 0; fi
    if [ "$count" -gt 1 ]; then say "❌ Ambiguous name. Use the row number from --list." >&2
    else say "❌ Entry '$target' not found in the registry." >&2; fi
    return 1
}

show_registry() {
    local i a
    read_registry || return 1
    printf '\n%-4s %-26s %-8s %-7s %-20s %s\n' '№' 'Server' 'Port' 'User' 'Alias' 'Key'
    printf '%s\n' '-------------------------------------------------------------------------------------------------'
    if [ "${#REG_HOSTS[@]}" -eq 0 ]; then say "No profiles. Add a server with --add."; return 0; fi
    for ((i=0;i<${#REG_HOSTS[@]};i++)); do
        a="${REG_ALIASES[i]}"; [ -n "$a" ] || a='(none)'
        printf '%-4s %-26.26s %-8s %-24s %-20.20s %s\n' "$((i+1))" "${REG_HOSTS[i]}" "${REG_PORTS[i]}" "${REG_USERS[i]}" "$a" "${REG_KEYS[i]}"
    done
    printf '\nEntries: %s. Registry: %s\n' "${#REG_HOSTS[@]}" "$REGISTRY"
}

key_fingerprint_file() {
    ssh-keygen -lf "$1" -E sha256 2>/dev/null | awk 'NR==1 {print $2}'
}

check_profile_index() {
    local i="$1" host port user key fp LAST_VERIFY_LOG LAST_VERIFY_RC
    host="${REG_HOSTS[i]}"; port="${REG_PORTS[i]}"; user="${REG_USERS[i]}"; key="${REG_KEYS[i]}"
    profile_destination "$i" || return 1
    printf '  %-30s ' "$user@$host:$port"
    if [ ! -f "$key" ]; then say "⚠️  missing local key: $key"; return 1; fi
    fp="${2:-}"
    [ -n "$fp" ] || fp=$(key_fingerprint_file "$key") || true
    if [ -z "$fp" ]; then say "❌ could not read fingerprint of private key"; return 1; fi
    if verify_selected_key "$host" "$port" "$user" "$key" "$fp" >/dev/null; then
        say "✅ key verified ($fp)"
        return 0
    fi
    if [ -t 0 ] && [ -f "${LAST_VERIFY_LOG:-}" ] && grep -Fq 'Server accepts key:' "$LAST_VERIFY_LOG"; then
        local retry=""
        read -rp "Retry with the key unlocked in a temporary agent? [y/N]: " retry || retry=N
        if [[ "$retry" =~ ^[Yy]$ ]] && (
            KEY="$key"; CONTROL_DIR=""; CONTROL_PATH=""; LOCK_DIR=""; AUTH_AGENT_PID=""; AUTH_AGENT_SOCK=""
            trap cleanup_modify EXIT
            start_temporary_key_agent
            CONTROL_PATH=""
            verify_selected_key "$host" "$port" "$user" "$key" "$fp"
        ); then
            say "✅ key verified ($fp)"
            return 0
        fi
    fi
    say "For encrypted keys, unlock with ssh-add and retry."
    say "❌ login with this key could not be verified (log: ${LAST_VERIFY_LOG:-unknown})"
    return 1
}

check_profiles() {
    local target="${1:-}" i ok=0 err=0 n
    if [ -n "$target" ]; then
        select_registry_target "$target" || return 1
        check_profile_index "$SELECTED_INDEX"
        return $?
    fi
    read_registry || return 1
    n=${#REG_HOSTS[@]}
    [ "$n" -gt 0 ] || { say "No profiles to check."; return 0; }
    say "Checking $n saved profiles. Network delays are possible."
    for ((i=0;i<n;i++)); do
        if check_profile_index "$i"; then ok=$((ok+1)); else err=$((err+1)); fi
    done
    say "Summary: $ok of $n verified; errors: $err."
    [ "$err" -eq 0 ]
}

diagnose_profile() {
    local target="$1" host port user key fp logfile rc=0 effective LAST_VERIFY_LOG LAST_VERIFY_RC
    select_registry_target "$target" || return 1
    host="${REG_HOSTS[SELECTED_INDEX]}"; port="${REG_PORTS[SELECTED_INDEX]}"
    user="${REG_USERS[SELECTED_INDEX]}"; key="${REG_KEYS[SELECTED_INDEX]}"
    profile_destination "$SELECTED_INDEX" || return 1
    say "=== Diagnostics: $user@$host:$port ==="
    say "Key: $key"
    [ -f "$key" ] || { say "❌ Private key missing."; return 1; }
    fp=$(key_fingerprint_file "$key") || true
    [ -n "$fp" ] || { say "❌ Could not read fingerprint of key."; return 1; }
    say "Fingerprint: $fp"
    say 'Effective SSH settings:'
    if effective=$(ssh -G -p "$port" -i "$key" -l "$user" "$host" 2>&1); then
        printf '%s\n' "$effective" | awk '$1 ~ /^(hostname|user|port|proxyjump|proxycommand|identitiesonly|identityfile|stricthostkeychecking|userknownhostsfile)$/ {print "  " $0}'
    else
        printf '%s\n' "$effective" | head -n 10
        say '❌ Local error in ssh_config.'
        return 1
    fi
    if verify_selected_key "$host" "$port" "$user" "$key" "$fp" >/dev/null; then
        say '✅ Authentication with the selected key verified.'
        return 0
    fi
    logfile="${LAST_VERIFY_LOG:-}"
    rc="${LAST_VERIFY_RC:-1}"
    [ -s "$logfile" ] || { say "Log SSH unavailable."; return 1; }
    if [ "$rc" -eq 0 ]; then say "SSH succeeded but the key could not be verified. Log: $logfile"; return 1; fi
    say "❌ SSH exited with code: $rc"
    if grep -Eqi '(REMOTE HOST IDENTIFICATION HAS CHANGED|host key verification failed)' "$logfile"; then
        say 'Cause: host key unverified or changed. Check fingerprint through a trusted channel.'
    elif grep -Eqi '(connection timed out|operation timed out)' "$logfile"; then
        say 'Cause: timeout. Check the network, VPN, routes and port filtering.'
    elif grep -Eqi '(connection refused)' "$logfile"; then
        say 'Port closed or sshd is not listening.'
    elif grep -Eqi '(sign_and_send_pubkey: signing failed|agent refused operation|incorrect passphrase|read_passphrase|error in libcrypto)' "$logfile"; then
        say 'Local SSH client or agent could not sign the request; check passphrase and ssh-agent.'
    elif grep -Eqi '(permission denied|authentications that can continue)' "$logfile"; then
        say 'The server rejected the key or policy restricts access sshd.'
    else
        say 'Cause unknown. Review the detailed log.'
    fi
    say "Detailed SSH log (permissions 600): $logfile"
    return 1
}

audit_profile() {
    local target="$1" host port user key fp
    select_registry_target "$target" || return 1
    host="${REG_HOSTS[SELECTED_INDEX]}"; port="${REG_PORTS[SELECTED_INDEX]}"
    user="${REG_USERS[SELECTED_INDEX]}"; key="${REG_KEYS[SELECTED_INDEX]}"
    profile_destination "$SELECTED_INDEX" || return 1
    [ -f "$key" ] || { say '❌ Private key missing.'; return 1; }
    fp=$(key_fingerprint_file "$key") || return 1
    [ -n "$fp" ] || { say '❌ Could not read fingerprint.'; return 1; }
    say "=== Audit Linux: $user@$host:$port ($fp) ==="
    say 'If key login fails, enter your password once. Remote keys will not be modified.'
    (set -o pipefail; linux_audit_payload report "$fp" | ssh -T -p "$port" -i "$key" -l "$user" \
        -o NumberOfPasswordPrompts=1 -o IdentitiesOnly=yes \
        -o ControlMaster=no -o ControlPath=none -o ConnectTimeout="${SKM_TIMEOUT:-10}" "$host" /bin/sh)
}

remove_profile() {
    local target="$1" i reply
    select_registry_target "$target" || return 1
    i=$SELECTED_INDEX
    say "Remove profile: ${REG_USERS[i]}@${REG_HOSTS[i]}:${REG_PORTS[i]} (alias: ${REG_ALIASES[i]:-(none)})"
    say 'Only the local registry entry will be deleted. ssh_config and remote keys will be preserved.'
    if [ ! -t 0 ]; then say '❌ Removal requires an interactive terminal.' >&2; return 1; fi
    read -rp 'Remove entry from the registry? [y/N]: ' reply
    reply=${reply:-N}
    if [[ ! "$reply" =~ ^[Yy]$ ]]; then say 'Canceled. Nothing deleted.'; return 0; fi
    admin --save remove no "${REG_HOSTS[i]}" "${REG_PORTS[i]}" "${REG_USERS[i]}" "${REG_KEYS[i]}" "${REG_ALIASES[i]}"
    DID_SAVE=1
    CLI_TARGET="${REG_USERS[i]}@${REG_HOSTS[i]}:${REG_PORTS[i]}"
    say '✅ Local entry removed. Remote access unchanged.'
}


# Dedicated identities are scoped to a user, host and port.
dedicated_path() {
    local dir="$SD/keys" stem candidate suffix=1 i used
    [[ ! -L "$dir" && ( ! -e "$dir" || ( -d "$dir" && -O "$dir" ) ) ]] || fail "Unsafe directory: $dir"
    stem=$(printf '%s' "$USERNAME-$HOST-$PORT" | LC_ALL=C tr -c 'a-zA-Z0-9._-' '_' | cut -c1-150)
    stem="$dir/skm-$stem"
    candidate="$stem"
    read_registry
    while :; do
        used=0
        for i in "${REG_KEYS[@]}"; do
            if [ "$candidate" = "$i" ]; then used=1; break; fi
        done
        if [[ "$used" = 0 && ! -e "$candidate" && ! -L "$candidate" && ! -e "$candidate.pub" && ! -L "$candidate.pub" ]]; then break; fi
        suffix=$((suffix+1)); candidate="$stem-$suffix"
    done
    KEY="$candidate"
    say "Dedicated key: $KEY"
}

select_add_key() {
    local i f known=() item
    if [ "$DEDICATED" = 0 ] && [ -t 0 ] && [ -t 1 ] && [ "$CLI_MODE" = add ]; then
        ui_choose 'SSH KEY SELECTION' 'Generate a dedicated key (recommended)' 'Select an existing key' 'Use the default key' 'Enter a custom path' || exit 0
        case "$REPLY" in
            1) DEDICATED=1 ;;
            2)
                read_registry
                for f in "${REG_KEYS[@]}" "$SD"/* "$SD/keys"/*; do
                    [[ -f "$f" && ! -L "$f" && "$f" != *[[:cntrl:]]* ]] || continue
                    head -c 100 "$f" | grep -q 'PRIVATE KEY-----' || continue
                    for item in "${known[@]}"; do [ "$item" != "$f" ] || continue 2; done
                    known[${#known[@]}]="$f"
                done
                [ "${#known[@]}" -gt 0 ] || fail 'No private keys found. Use a custom path.'
                ui_choose 'SELECT PRIVATE KEY' "${known[@]}" || exit 0
                KEY="${known[REPLY-1]}" ;;
            3) KEY="$SD/id_ed25519" ;;
            4) prompt 'Private key path' "$default_key"; KEY="$REPLY" ;;
        esac
    elif [ "$DEDICATED" = 0 ]; then
        DEDICATED=1
    fi
    if [ "$DEDICATED" = 1 ]; then dedicated_path; fi
}

# Offline inventory. A missing file never counts as a verified identity.
inventory_keys() {
    local i j k fp group total n
    read_registry
    n=${#REG_KEYS[@]}
    IDS=(); FPS=(); COUNTS=(); GROUPS_BY_KEY=(); SHARED=0; UNIQUE=0; UNKNOWN=0
    for ((i=0;i<n;i++)); do
        IDS[i]="${REG_USERS[i]}@${REG_HOSTS[i]}:${REG_PORTS[i]}"
        k="${REG_KEYS[i]}"; fp=""
        for ((j=0;j<i;j++)); do
            if [ "$k" = "${REG_KEYS[j]}" ]; then fp="${FPS[j]}"; break; fi
        done
        if [ "$j" = "$i" ] && [ -f "$k" ]; then fp=$(key_fingerprint_file "$k" || true); fi
        [[ "$fp" = SHA256:* ]] || fp=""
        FPS[i]="$fp"
        if [ -z "$fp" ]; then UNKNOWN=$((UNKNOWN+1)); fi
        group="$fp"; [ -n "$group" ] || group="missing:$k"
        GROUPS_BY_KEY[i]="$group"
    done
    for ((i=0;i<n;i++)); do
        total=0
        for ((j=0;j<n;j++)); do
            if [ "${GROUPS_BY_KEY[j]}" = "${GROUPS_BY_KEY[i]}" ]; then total=$((total+1)); fi
        done
        COUNTS[i]=$total
        if [ -n "${FPS[i]}" ] && [ "$total" -gt 1 ]; then SHARED=$((SHARED+1)); fi
    done
}
audit_keys() {
    local i j n
    inventory_keys
    n=${#IDS[@]}
    say 'SSH KEY AUDIT • Local registry only. No server connections.'
    for ((i=0;i<n;i++)); do
        for ((j=0;j<i;j++)); do
            [ "${GROUPS_BY_KEY[j]}" != "${GROUPS_BY_KEY[i]}" ] || continue 2
        done
        if [ -z "${FPS[i]}" ]; then say "UNKNOWN • Missing or unreadable key • ${COUNTS[i]} path reference(s)"
        else
            UNIQUE=$((UNIQUE+1))
            if [ "${COUNTS[i]}" -gt 1 ]; then say "SHARED • ${COUNTS[i]} profiles • ${FPS[i]}"
            else say "SINGLE PROFILE • ${FPS[i]}"; fi
        fi
        for ((j=i;j<n;j++)); do
            if [ "${GROUPS_BY_KEY[j]}" = "${GROUPS_BY_KEY[i]}" ]; then
                printf '  %s  %s\n' "${IDS[j]}" "${REG_KEYS[j]}"
            fi
        done
    done
    say 'A single local reference does not prove that earlier keys were revoked.'
    say "Profiles: $n | Unique fingerprints: $UNIQUE | Shared profiles: $SHARED | Single: $((n-SHARED-UNKNOWN)) | Unknown: $UNKNOWN"
}

migrate_keys() {
    local ORIGINAL=() IDS=() FPS=() COUNTS=() GROUPS_BY_KEY=() SHARED UNIQUE UNKNOWN
    local i j n count=0 chosen=() labels=() target rc done_count=0 skipped=0 failed=0 ui_start=0
    [ -t 0 ] && [ -t 1 ] || usage_error 'Migration requires an interactive terminal.'
    inventory_keys
    ORIGINAL=("${REG_KEYS[@]}")
    n=${#IDS[@]}
    [ "$n" -gt 0 ] || { say 'No saved profiles.'; return 0; }
    for ((i=0;i<n;i++)); do
        chosen[i]=" "
        if [ -n "${FPS[i]}" ] && [ "${COUNTS[i]}" -gt 1 ]; then chosen[i]=x; fi
    done
    while :; do
        labels=('Review selection' 'Select shared profiles' 'Clear selection')
        count=0
        for ((i=0;i<n;i++)); do
            if [ "${chosen[i]}" = x ]; then count=$((count+1)); fi
            if [ -z "${FPS[i]}" ]; then j=unknown
            elif [ "${COUNTS[i]}" -gt 1 ]; then j="shared ×${COUNTS[i]}"
            else j=single; fi
            labels[i+3]="[${chosen[i]}] ${IDS[i]}  ($j)"
        done
        labels[0]="Review selection ($count)"
        ui_menu 'DEDICATED KEYS • Enter toggles a profile' "${labels[@]}" '← Back'
        case "$MENU_PICK" in
            1) if [ "$count" -gt 0 ]; then break; fi ;;
            2|3) for ((i=0;i<n;i++)); do
                     chosen[i]=" "
                     if [[ "$MENU_PICK" = 2 && -n "${FPS[i]}" && "${COUNTS[i]}" -gt 1 ]]; then chosen[i]=x; fi
                 done ;;
            *) i=$((MENU_PICK-4))
               if ((i<0 || i>=n)); then return 0; fi
               ui_start=$((MENU_PICK-1))
               if [ "${chosen[i]}" = x ]; then chosen[i]=" "; else chosen[i]=x; fi ;;
        esac
    done
    ui_start=0
    ui_clear
    say "MIGRATION PLAN • $count profile(s)"
    for ((i=0;i<n;i++)); do
        if [ "${chosen[i]}" = x ]; then printf '  %s  %s\n' "${IDS[i]}" "${FPS[i]:-unknown}"; fi
    done
    say "One new key per profile in $SD/keys. Each profile is confirmed separately."
    say 'Keep a recovery session open. Backups restore local settings only.'
    say 'Old private keys stay on disk. Remote revocation is optional and separate.'
    confirm 'Start migration?' || return 0
    for ((i=0;i<n;i++)); do
        [ "${chosen[i]}" = x ] || continue
        target="${IDS[i]}"
        ui_menu "MIGRATE • $target" 'Check access and migrate' 'Skip this profile' 'Stop migration'
        case "$MENU_PICK" in 1) ;; 2) skipped=$((skipped+1)); continue ;; *) break ;; esac
        ui_clear
        if ! run_manager --check "$target"; then
            if ! confirm 'Current login unverified. Try another sign-in method?'; then skipped=$((skipped+1)); continue; fi
        fi
        rc=0
        SKM_EXPECTED_PATH="${ORIGINAL[i]}" SKM_EXPECTED_FP="${FPS[i]}" run_manager --new-key "$target" --dedicated || rc=$?
        case "$rc" in
            130|143) return "$rc" ;;
            0) read_registry
               local changed=0
               for ((j=0;j<${#REG_KEYS[@]};j++)); do
                   if [[ "${REG_USERS[j]}@${REG_HOSTS[j]}:${REG_PORTS[j]}" = "$target" && "${REG_KEYS[j]}" != "${ORIGINAL[i]}" ]]; then changed=1; fi
               done
               if [ "$changed" = 1 ]; then done_count=$((done_count+1)); else skipped=$((skipped+1)); fi ;;
            *) failed=$((failed+1)); say "Review $target before retrying. Exit code $rc." ;;
        esac
        ui_wait
    done
    say 'The audit tracks current local assignments only. Check remote authorizations separately.'
    say "Verified: $done_count | Skipped: $skipped | Needs review: $failed | Not started: $((count-skipped-failed-done_count))"
    [ "$failed" = 0 ]
}


ask_add_inputs() {
    HOST="$CLI_HOST"; USERNAME="$CLI_USER"; PORT="$CLI_PORT"; KEY="$CLI_KEY"; ALIAS="$CLI_ALIAS"
    if [ -z "$HOST" ] && [ -t 0 ]; then read -rp 'Server IP or hostname: ' HOST || true; fi
    local saved="" cfg="" default_user=root default_port=22 default_key="$HOME/.ssh/id_ed25519" candidate="" resolved="" old_key=""
    DEST=""
    LOGIN_KEY="${CLI_LOGIN_KEY:-}"
    if [ "$CLI_MODE" = add ]; then
        USERNAME=${USERNAME:-root}; PORT=${PORT:-22}; validate_connection
        USERNAME="$CLI_USER"; PORT="$CLI_PORT"
        CONFIG="$HOME/.ssh/config"
        if [ -f "$CONFIG" ]; then
            saved=$(awk -v h="$HOST" '
              tolower($1)=="host" {alias=$2; gsub(/"/,"",alias); if(alias==h) exact=alias; next}
              tolower($1)=="match" {alias=""}
              tolower($1)=="hostname" && $2==h && alias ~ /^[a-zA-Z0-9._:-]+$/ {names[++n]=alias}
              END {if(exact!="") print exact; else if(n==1) print names[1]}' "$CONFIG")
        fi
        if [ -n "$ALIAS" ]; then validate_alias; fi
        candidate=${ALIAS:-$saved}
        if [ -t 0 ]; then
            read -rp "Save alias in SSH config? [Y/n]: " ADD_CONFIG || exit 1
            ADD_CONFIG=${ADD_CONFIG:-Y}
            if [[ "$ADD_CONFIG" =~ ^[Yy]$ ]] && [ -z "$ALIAS" ]; then
                read -rp "SSH alias [${saved:-$HOST}]: " ALIAS || exit 1
                ALIAS=${ALIAS:-${saved:-$HOST}}
                validate_alias
                candidate="$ALIAS"
            fi
        elif [ -n "$ALIAS" ]; then ADD_CONFIG=Y; else ADD_CONFIG=N; fi
        if [ -n "$saved" ] && [[ "$saved" != -* && "$saved" != *[!a-zA-Z0-9._:-]* ]]; then
            if [ "$saved" = "$HOST" ]; then
                resolved=$(ssh -G "$saved" 2>/dev/null | awk '$1=="hostname"{print $2}') || fail "Error SSH config"
                HOST="$resolved"
            fi
        fi
        if [ -n "$candidate" ] && [[ "$candidate" != -* && "$candidate" != *[!a-zA-Z0-9._:-]* ]]; then
            cfg=$(ssh -G "$candidate" 2>/dev/null) || fail "Error SSH config"
            resolved=$(printf '%s\n' "$cfg" | awk '$1=="hostname"{print $2}')
            if [ "$resolved" = "$HOST" ] && [ -f "$CONFIG" ] &&
               [ "$(ALIAS="$candidate" config_alias_occurrences)" = "1 0" ]; then
                DEST="$candidate"
                default_user=$(printf '%s\n' "$cfg" | awk '$1=="user"{print $2}')
                default_port=$(printf '%s\n' "$cfg" | awk '$1=="port"{print $2}')
                old_key=$(printf '%s\n' "$cfg" | awk '$1=="identityfile"{sub(/^identityfile /,""); k=$0; n++} END{if(n==1)print k}')
                case "$old_key" in "~/"*) old_key="$HOME/${old_key#\~/}" ;; esac
                if [ -f "$old_key" ]; then default_key="$old_key"; fi
                say "Saved connection $DEST → $default_user@$HOST:$default_port ($default_key)"
            fi
        fi
    fi
    DEST=${DEST:-$HOST}
    if [ -z "$USERNAME" ] && [ -t 0 ]; then read -rp "Username [$default_user]: " USERNAME || exit 1; fi
    USERNAME=${USERNAME:-$default_user}
    if [ -z "$PORT" ] && [ -t 0 ]; then read -rp "SSH port [$default_port]: " PORT || exit 1; fi
    PORT=${PORT:-$default_port}
    validate_connection
    if [ -z "$KEY" ]; then select_add_key; fi

    KEY=${KEY:-$default_key}
    case "$KEY" in "~/"*) KEY="$HOME/${KEY#\~/}" ;; esac
    [[ "$KEY" != *$'\n'* && "$KEY" != *$'\r'* && "$KEY" != *$'\t'* ]] || fail 'Tabs and newlines are not allowed in key paths.'
    case "$KEY" in /*) ;; *) KEY="$PWD/$KEY" ;; esac
    if [ -n "$ALIAS" ]; then validate_alias; fi
    if [ "$CLI_MODE" = add ]; then
        if [[ "$ADD_CONFIG" =~ ^[Yy]$ ]]; then config_quoted_key >/dev/null; fi
        if [ -n "$old_key" ] && [ ! -f "$old_key" ]; then old_key=""; fi
        if [ "$DEDICATED" = 1 ] && [ -z "$old_key" ]; then
            local idx
            for ((idx=0;idx<${#REG_KEYS[@]};idx++)); do
                if [[ "${REG_HOSTS[idx]}" = "$HOST" && "${REG_PORTS[idx]}" = "$PORT" && "${REG_USERS[idx]}" = "$USERNAME" && -f "${REG_KEYS[idx]}" ]]; then
                    old_key="${REG_KEYS[idx]}"; break
                fi
            done
        fi
        if [ -z "$LOGIN_KEY" ] && [ -t 0 ]; then
            read -rp "Key for initial login [${old_key:-$KEY}]: " LOGIN_KEY || exit 1
        fi
        LOGIN_KEY=${LOGIN_KEY:-${old_key:-$KEY}}
        case "$LOGIN_KEY" in "~/"*) LOGIN_KEY="$HOME/${LOGIN_KEY#\~/}" ;; /*) ;; *) LOGIN_KEY="$PWD/$LOGIN_KEY" ;; esac
        if [ "$LOGIN_KEY" != "$KEY" ] && [ ! -f "$LOGIN_KEY" ]; then
            fail "Login key not found: $LOGIN_KEY"
        fi
        say "Initial login: $USERNAME@$HOST:$PORT via $DEST, key $LOGIN_KEY"
    fi
}

preview_add() {
    local a counts single shared key_status config_status
    # Strict dry-run: no mkdir, ssh, ssh-keygen or changes to known_hosts/config/registry.
    ask_add_inputs
    a=${ALIAS:-$HOST}
    ALIAS="$a"; validate_alias
    say '┌────────────────── DRY-RUN: planned changes ──────────────────┐'
    printf '  Server:       %s@%s:%s\n' "$USERNAME" "$HOST" "$PORT"
    printf '  SSH key:     %s\n' "$KEY"
    if [ -f "$KEY" ]; then key_status='exists; verify the key pair'; else key_status='none; offer to generate ED25519'; fi
    printf '  Local key: %s\n' "$key_status"
    say '  1. Verify host key, stop on mismatch'
    say '  2. Open SSH master session (preview only)'
    say '  3. Linux: audit and install in passwd home; on failure offer sudo to repair permissions/SELinux'
    say '  4. Verify login with the specified private key'
    printf '  5. Save the verified connection to the registry: %s\n' "$REGISTRY"
    if [ -f "$HOME/.ssh/config" ]; then
        CONFIG="$HOME/.ssh/config"
        counts=$(config_alias_occurrences) || counts='? ?'
        read -r single shared <<< "$counts"
        if [ "$single" -gt 1 ] || [ "$shared" -gt 0 ]; then
            config_status='automatic update disabled (shared or duplicate Host)'
        elif [ "$single" -eq 1 ]; then config_status='update the matching block after confirmation'
        else config_status='add a block after verification ssh -G'; fi
    else config_status='create ~/.ssh/config after confirmation'; fi
    printf '  6. SSH alias: %s (%s)\n' "$a" "$config_status"
    say '└──────────────────────────────────────────────────────────────┘'
    say 'DRY-RUN complete. No writes, SSH connections or keys generated.'
}

# The session holds the writer lock for the entire change.
run_change() (
    local DEDICATED=0 CLI_MODE=tui CLI_TARGET="" CLI_HOST="" CLI_USER="" CLI_PORT="" CLI_KEY="" CLI_ALIAS="" CLI_LOGIN_KEY=""
    local HOST="" USERNAME="" PORT="" DEST="" KEY="" ALIAS="" ADD_CONFIG=N LOGIN_KEY="" LOGIN_METHOD=normal
    local CONTROL_PATH="" CONTROL_DIR="" AUTH_AGENT_PID="" AUTH_AGENT_SOCK="" DID_SAVE=0
    local CONFIG="" OLD_FP="" CURRENT_KEY="" MENU_PICK=0 STATUS=""
    local REG_HOSTS=() REG_PORTS=() REG_USERS=() REG_KEYS=() REG_ALIASES=()
    parse_args "$@"
    trap 'finish_change $?' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    case "$CLI_MODE" in
        add|new-key) add_flow ;;
        remove) remove_profile "$CLI_TARGET" ;;
        *) exit "$RC_USAGE" ;;
    esac
)

finish_change() {
    local rc="$1" target="$CLI_TARGET" result="OK"
    trap '' INT TERM
    cleanup_modify
    if [ "$CLI_MODE" != remove ] && [ -n "${HOST:-}" ]; then target="$USERNAME@$HOST:$PORT"; fi
    if [ "${DID_SAVE:-0}" = 0 ]; then result="Canceled"; fi
    if [ "$rc" = "$RC_PARTIAL" ]; then result="Partial"; elif [ "$rc" != 0 ]; then result="Error $rc"; fi
    admin --event "$CLI_MODE" "$target" "$result" || true
}
cleanup_modify() {
    if [ -n "${CONTROL_PATH:-}" ]; then
        ssh -S "$CONTROL_PATH" -O exit -p "$PORT" -l "$USERNAME" "$DEST" >/dev/null 2>&1 || true
    fi
    # ssh-agent is isolated to the current add-flow. No private-key passphrase
    # or server password is cached by the script, logged, or saved to disk.
    if [ -n "${AUTH_AGENT_PID:-}" ] && [ -n "${AUTH_AGENT_SOCK:-}" ]; then
        SSH_AGENT_PID="$AUTH_AGENT_PID" SSH_AUTH_SOCK="$AUTH_AGENT_SOCK" ssh-agent -k >/dev/null 2>&1 || true
    fi
    if [ -n "${CONTROL_DIR:-}" ] && [ -d "$CONTROL_DIR" ]; then rm -rf "$CONTROL_DIR"; fi

}

# OpenSSH multiplexing: log in to the target ONCE (password/keyboard-interactive
# if necessary); all setup commands must use the *same* live master socket.
# A missing socket is an error, never a reason to ask for the password again.
choose_login_method() {
    local pick path fallback="${1:-no}"
    while :; do
        if [ "$fallback" = yes ]; then
            ui_menu "Current key unavailable • $HOST" 'Sign in with password' 'Use another SSH key' '← Back'
            case "$MENU_PICK" in
                1) pick=3 ;;
                2) pick=2 ;;
                *) say "Profile unchanged."; exit 0 ;;
            esac
        else
        ui_menu "SIGN-IN METHOD • $USERNAME@$HOST:$PORT" \
            'Use current SSH key' 'Use another SSH key' \
            'Sign in with password' 'Choose automatically' '← Back'
        pick="$MENU_PICK"
        fi
        ui_clear
        case "$pick" in
            1|4)
                if [ -z "$OLD_FP" ]; then
                    if [ "$pick" = 4 ]; then fallback=yes; continue; fi
                    say "Current key missing or unreadable. Choose another key or password."
                    ui_wait
                    continue
                fi
                LOGIN_KEY="$CURRENT_KEY"
                if [ "$pick" = 4 ]; then LOGIN_METHOD=auto; else LOGIN_METHOD=key; fi
                ;;
            2)
                read -rp "Path to another private key (Enter — back): " path || exit 1
                [ -n "$path" ] || continue
                case "$path" in "~/"*) path="$HOME/${path#\~/}" ;; /*) ;; *) path="$PWD/$path" ;; esac
                if [[ ! -f "$path" || ! -r "$path" || "$path" = *.pub ]]; then
                    say "Choose a readable private key file."; ui_wait; continue
                fi
                LOGIN_METHOD=key
                LOGIN_KEY="$path"
                ;;
            3) LOGIN_METHOD=password; LOGIN_KEY="" ;;
            *) say "Canceled. Profile unchanged."; exit 0 ;;
        esac
        return 0
    done
}

open_control_session() {
    local -a hostkey_options
    hostkey_options=(-o StrictHostKeyChecking=ask -o BatchMode=no)
    case "${LOGIN_METHOD:-normal}" in
        password)
            say "Enter your password or server response in SSH."
            hostkey_options+=(-o PubkeyAuthentication=no -o PasswordAuthentication=yes
                -o KbdInteractiveAuthentication=yes -o PreferredAuthentications=keyboard-interactive,password)
            ;;
        key|auto)
            say "Signing in with key $LOGIN_KEY"
            hostkey_options+=(-i "$LOGIN_KEY" -o PubkeyAuthentication=yes -o PreferredAuthentications=publickey)
            ;;
        normal)
            hostkey_options+=(-i "$LOGIN_KEY")
            ;;
    esac
    ssh -M -S "$CONTROL_PATH" \
        "${hostkey_options[@]}" \
        -o ControlMaster=yes -o ControlPersist=300 \
        -o NumberOfPasswordPrompts=1 \
        -o ConnectTimeout="${SKM_TIMEOUT:-10}" \
        -o IdentityAgent="$INITIAL_AGENT" \
        -o IdentitiesOnly=yes -o CertificateFile=none \
        -p "$PORT" -Nf \
        -l "$USERNAME" "$DEST" || return 1
    ssh -S "$CONTROL_PATH" -O check -p "$PORT" -l "$USERNAME" "$DEST" >/dev/null 2>&1 || \
        fail "SSH master session inactive after login."
}

run_controlled_ssh() {
    ssh -S "$CONTROL_PATH" -O check -p "$PORT" -l "$USERNAME" "$DEST" >/dev/null 2>&1 || \
        fail "SSH master session closed. Stopping without another password prompt."
    ssh -T -S "$CONTROL_PATH" -p "$PORT" \
        -o ControlMaster=no \
        -o PubkeyAuthentication=no -o GSSAPIAuthentication=no -o HostbasedAuthentication=no \
        -o BatchMode=yes \
        -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no \
        -l "$USERNAME" "$DEST" "$@"
}

# Use a short socket path, since macOS TMPDIR can be very long, and Unix-domain
# socket paths have a platform-specific length limit.
start_temporary_key_agent() {
    local agent_output agent_pid
    CONTROL_DIR=$(mktemp -d /tmp/skm.XXXXXXXX) || fail "Could not create temporary directory SSH."
    chmod 700 "$CONTROL_DIR"
    CONTROL_PATH="$CONTROL_DIR/c"
    AUTH_AGENT_SOCK="$CONTROL_DIR/a"
    command -v ssh-agent >/dev/null 2>&1 || fail "Missing ssh-agent. Required to enter the key passphrase only once."
    command -v ssh-add >/dev/null 2>&1 || fail "Missing ssh-add."
    agent_output=$(ssh-agent -a "$AUTH_AGENT_SOCK" -s) || fail "Could not start temporary ssh-agent."
    agent_pid=$(printf '%s\n' "$agent_output" | sed -n 's/^SSH_AGENT_PID=\([0-9][0-9]*\);.*/\1/p')
    [ -n "$agent_pid" ] || fail "Could not determine PID ssh-agent."
    AUTH_AGENT_PID="$agent_pid"
    SSH_AGENT_PID="$AUTH_AGENT_PID"
    SSH_AUTH_SOCK="$AUTH_AGENT_SOCK"
    export SSH_AGENT_PID SSH_AUTH_SOCK

    # One ssh-add is the only place that can ask for a private-key passphrase.
    # ssh-add -L gives the public half without calling ssh-keygen -y (which
    # would otherwise request the passphrase independently).
    say "Loading the key into a dedicated temporary SSH agent (passphrase, if needed, enter once)."
    if ! ssh-add "$KEY"; then
        if system_fips_enabled; then
            say "In FIPS mode OpenSSH does not support ED25519. Use an RSA key with at least 3072 bits."
        fi
        fail "Could not load private key into ssh-agent."
    fi
}

# PowerShell -EncodedCommand uses UTF-16LE. No shell metacharacters are
# transmitted to cmd.exe / PowerShell as part of the command itself.
windows_powershell() {
    local encoded payload
    command -v iconv >/dev/null && command -v base64 >/dev/null || return 1
    # The short bootstrap avoids cmd.exe's 8191-character command limit.
    # The actual script travels as base64 on stdin (ASCII, no codepage issues).
    payload=$(base64 | tr -d '\r\n') || return 1
    encoded=$(printf '%s' '$ErrorActionPreference="Stop"; $src=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String([Console]::In.ReadToEnd())); & ([ScriptBlock]::Create($src))' | iconv -f UTF-8 -t UTF-16LE | base64 | tr -d '\r\n') || return 1
    printf '%s\n' "$payload" | run_controlled_ssh "powershell.exe -NoLogo -NoProfile -NonInteractive -EncodedCommand $encoded"
}

install_windows_key() {
    local role mode answer
    role=$(printf '%s' '$p = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent()); if ($p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { "ADMIN" } else { "USER" }' | windows_powershell) || return 1
    role=$(printf '%s\n' "$role" | tr -d '\r' | awk '/^(ADMIN|USER)$/ {print; exit}')
    case "$role" in
        ADMIN)
            say 'Windows: account has administrator privileges.'
            say 'By default OpenSSH uses a shared ProgramData\ssh\administrators_authorized_keys.'
            say 'Warning: this key may grant access as other administrators using the same file.'
            read -rp 'Use the shared administrators file? [y/N]: ' answer
            if [[ "$answer" =~ ^[Yy]$ ]]; then mode=admin
            else
                read -rp 'Use personal authorized_keys (only if sshd_config allows it)? [y/N]: ' answer
                [[ "$answer" =~ ^[Yy]$ ]] || return 1
                mode=user
            fi ;;
        USER) mode=user ;;
        *) say 'Could not determine permissions for Windows-user.'; return 1 ;;
    esac
    {
        printf '$mode = "%s"\n$key = "%s %s %s"\n' "$mode" "$KEY_TYPE" "$KEY_DATA" "$KEY_COMMENT"
        cat <<'WINDOWS_PS'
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
WINDOWS_PS
    } | windows_powershell
}

unix_install_payload() {
cat <<REMOTE_SH
set -e
umask 077

if [ "\$(uname -s)" = Linux ]; then
    if command -v getent >/dev/null 2>&1; then
        PASSWD_HOME=\$(getent passwd "\$(id -u)" | cut -d: -f6)
        [ -z "\$PASSWD_HOME" ] || HOME="\$PASSWD_HOME"
    fi
fi
case "\$HOME" in /*) ;; *) echo 'Invalid account home' >&2; exit 1 ;; esac
[ -d "\$HOME" ] || { echo 'Account home does not exist' >&2; exit 1; }
SSH_DIR="\$HOME/.ssh"
AUTH_KEYS="\$SSH_DIR/authorized_keys"

[ ! -L "\$SSH_DIR" ] || { echo '.ssh is a symlink; refusing to edit' >&2; exit 1; }
mkdir -p "\$SSH_DIR"
[ -O "\$SSH_DIR" ] || { echo '.ssh is not owned by login account' >&2; exit 43; }
chmod 700 "\$SSH_DIR"
[ ! -L "\$AUTH_KEYS" ] || { echo "authorized_keys is a symlink; refusing to edit" >&2; exit 1; }
[ ! -e "\$AUTH_KEYS" ] || [ -f "\$AUTH_KEYS" ] || { echo 'authorized_keys is not a regular file' >&2; exit 1; }
if [ -e "\$AUTH_KEYS" ]; then
    [ -O "\$AUTH_KEYS" ] || { echo 'authorized_keys is not owned by login account' >&2; exit 43; }
    links=\$(stat -c %h "\$AUTH_KEYS" 2>/dev/null || stat -f %l "\$AUTH_KEYS" 2>/dev/null || true)
    [ "\$links" = 1 ] || { echo 'Cannot verify single-link authorized_keys; refusing to edit' >&2; exit 1; }
else
    (set -C; : > "\$AUTH_KEYS") || exit 1
fi
chmod 600 "\$AUTH_KEYS"

KEY_TYPE='$KEY_TYPE_ESCAPED'
KEY_DATA='$KEY_DATA_ESCAPED'
KEY_COMMENT='$KEY_COMMENT_ESCAPED'

# Ignore comment lines; a key can be preceded by authorized_keys options.
scan_rc=0
awk -v type="\$KEY_TYPE" -v blob="\$KEY_DATA" '
    /^[[:space:]]*#/ { next }
    {
        # Tokenize authorized_keys fields, respecting quoted options such as
        # command="echo ssh-ed25519 AAA..." and backslash escapes in quotes.
        n=0; field=""; quoted=0; escaped=0
        fields[1]=""; fields[2]=""; fields[3]=""
        for (i=1; i<=length(\$0); i++) {
            c=substr(\$0,i,1)
            if (escaped) { field=field c; escaped=0; continue }
            if (c=="\\\\" && quoted) { field=field c; escaped=1; continue }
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
' "\$AUTH_KEYS" || scan_rc=\$?
[ "\$scan_rc" = 0 ] || [ "\$scan_rc" = 10 ] || { echo 'Cannot parse authorized_keys safely' >&2; exit 1; }
if [ "\$scan_rc" = 0 ]; then
    echo "Key already installed. No duplicate added."
else
    TMP_AUTH=\$(mktemp "\$SSH_DIR/.authorized_keys.tmp.XXXXXXXX")
    trap 'rm -f "\$TMP_AUTH"' EXIT HUP INT TERM
    cat "\$AUTH_KEYS" > "\$TMP_AUTH"
    # A file without trailing LF must be separated from the appended key.
    if [ -s "\$AUTH_KEYS" ] && [ "\$(tail -c 1 "\$AUTH_KEYS" | od -An -tu1 | tr -d '[:space:]')" != 10 ]; then
        printf '\n' >> "\$TMP_AUTH"
    fi
    printf '%s %s %s\n' "\$KEY_TYPE" "\$KEY_DATA" "\$KEY_COMMENT" >> "\$TMP_AUTH"
    chmod 600 "\$TMP_AUTH"
    BACKUP=\$(mktemp "\$AUTH_KEYS.bak.XXXXXXXX")
    cp -p "\$AUTH_KEYS" "\$BACKUP"
    chmod 600 "\$BACKUP"
    mv -f "\$TMP_AUTH" "\$AUTH_KEYS"
    trap - EXIT HUP INT TERM
    echo "Key added atomically. Backup: \$BACKUP"
fi

# Repair final file/directory permissions and SELinux labels even for existing keys.
chmod 700 "\$SSH_DIR"
chmod 600 "\$AUTH_KEYS"
if [ "\$(uname -s)" = Linux ]; then
    if [ "\${SSH_SETUP_PRIVILEGED:-0}" != 1 ] && command -v getenforce >/dev/null 2>&1 && [ "\$(getenforce 2>/dev/null || echo Unknown)" != Disabled ]; then
        if command -v restorecon >/dev/null 2>&1; then
            if ! restorecon -v "\$SSH_DIR" "\$AUTH_KEYS"; then
                echo '⚠ restorecon could not repair SELinux context; verification required with sudo.' >&2
                exit 42
            fi
        else
            echo '⚠ SELinux enabled but restorecon not found.' >&2
        fi
        if command -v matchpathcon >/dev/null 2>&1; then
            matchpathcon -V "\$SSH_DIR" "\$AUTH_KEYS" || { echo '⚠ SELinux context differs from policy.' >&2; exit 42; }
        fi
    fi
    # Flush data and rename metadata to persistent storage. This cannot protect
    # against an external boot-time overwrite, a rollback, or a volatile mount.
    if sync -f "\$SSH_DIR" 2>/dev/null; then
        echo '✅ Write synced to disk.'
    else
        sync || { echo '❌ Could not sync write.' >&2; exit 1; }
        echo '✅ Completed sync (compatible mode).'
    fi
    stat -c 'authorized_keys after write: inode=%i size=%s mtime=%y' "\$AUTH_KEYS" || true
fi
REMOTE_SH
}

# Linux fallback: explicit sudo approval; repair only the login user's own SSH files.
# The private key and server password are never transmitted to this helper.
linux_sudo_payload() {
    local installer64="$1"
    printf "INSTALLER64='%s'\n" "$installer64"
    cat <<'ROOT_REPAIR'
set -eu
[ "$(id -u)" = 0 ] || exit 1
case "${SUDO_UID:-}" in ''|*[!0-9]*) echo 'Missing SUDO_UID' >&2; exit 1 ;; esac
[ "$SUDO_UID" != 0 ] || { echo 'Unexpected root login' >&2; exit 1; }
for cmd in getent python3 runuser base64; do
    command -v "$cmd" >/dev/null 2>&1 || { echo "Missing sudo helper dependency: $cmd" >&2; exit 1; }
done
record=$(getent passwd "$SUDO_UID")
account=$(printf '%s\n' "$record" | cut -d: -f1)
account_home=$(printf '%s\n' "$record" | cut -d: -f6)
[ -n "$account" ] && [ -d "$account_home" ] || exit 1
# Use no-follow descriptor operations instead of recursive chown in a user-writable home.
# Refuse symlinks, special files, foreign owners and multiply-linked authorized_keys.
command -v python3 >/dev/null 2>&1 || { echo 'Safe ownership repair with sudo requires python3.' >&2; exit 1; }
python3 -I - "$SUDO_UID" <<'PY_REPAIR'
import os, pwd, stat, sys
uid = int(sys.argv[1]); pw = pwd.getpwuid(uid); gid = pw.pw_gid
if not pw.pw_dir.startswith('/') or pw.pw_dir == '/':
    raise SystemExit('Unsafe account home')
flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
home = os.open(pw.pw_dir, flags)
try:
    home_info = os.fstat(home)
    if home_info.st_uid not in (0, uid):
        raise SystemExit('Home belongs to another account; refusing automatic repair')
    if home_info.st_mode & 0o022:
        if home_info.st_uid != uid:
            raise SystemExit('Root-owned home is writable by group/others; repair manually')
        os.fchmod(home, stat.S_IMODE(home_info.st_mode) & ~0o022)
        print('Removed group/other write permission from account home (StrictModes)')
    try:
        os.mkdir('.ssh', 0o700, dir_fd=home)
    except FileExistsError:
        pass
    d = os.open('.ssh', flags, dir_fd=home)
    try:
        if os.fstat(d).st_uid not in (0, uid):
            raise SystemExit('.ssh belongs to another account; refusing automatic repair')
        # Repair existing file before making directory writable by user.
        try:
            info = os.stat('authorized_keys', dir_fd=d, follow_symlinks=False)
        except FileNotFoundError:
            info = None
        if info is not None:
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid not in (0, uid):
                raise SystemExit('Unsafe authorized_keys; refusing automatic repair')
            f = os.open('authorized_keys', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=d)
            try:
                current = os.fstat(f)
                if (current.st_dev, current.st_ino) != (info.st_dev, info.st_ino) or not stat.S_ISREG(current.st_mode) or current.st_nlink != 1 or current.st_uid not in (0, uid):
                    raise SystemExit('authorized_keys changed during repair')
                os.fchown(f, uid, gid); os.fchmod(f, 0o600)
            finally:
                os.close(f)
        os.fchown(d, uid, gid); os.fchmod(d, 0o700)
    finally:
        os.close(d)
finally:
    os.close(home)
print('Ownership and permissions repaired for login account: ' + pw.pw_name)
PY_REPAIR
# Run the actual key installation as the original account, not as root.
# Explicit HOME prevents sudo/runuser from redirecting the key to /root.
installer=$(printf '%s' "$INSTALLER64" | base64 -d) || exit 1
[ -n "$installer" ] || exit 1
runuser -u "$account" -- env HOME="$account_home" SSH_SETUP_PRIVILEGED=1 /bin/sh -c "$installer" || exit 1
if command -v getenforce >/dev/null 2>&1 && [ "$(getenforce)" != Disabled ]; then
    if command -v restorecon >/dev/null 2>&1; then
        restorecon -v -- "$account_home/.ssh" "$account_home/.ssh/authorized_keys" || { echo '⚠ restorecon failed; check SELinux policy.' >&2; exit 42; }
        if command -v matchpathcon >/dev/null 2>&1; then
            matchpathcon -V "$account_home/.ssh" "$account_home/.ssh/authorized_keys" || exit 42
        fi
    else
        echo '⚠ SELinux enabled, restorecon missing; context not repaired.' >&2
    fi
fi
ROOT_REPAIR
}

linux_sudo_install() {
    local installer64 payload64 answer command
    [ -t 0 ] || { say 'sudo requires an interactive terminal.'; return 1; }
    say 'Key installation or verification failed. Try sudo to repair ownership, permissions and SELinux.'
    say 'Will repair .ssh/authorized_keys and remove group or other write access if needed from your home (StrictModes). sudoers and sshd_config will remain unchanged.'
    read -rp 'Try repair using sudo? [y/N]: ' answer
    [[ "$answer" =~ ^[Yy]$ ]] || return 1
    ensure_remote_repair || exit 6
    installer64=$(unix_install_payload | base64 | tr -d '\r\n') || return 1
    payload64=$(linux_sudo_payload "$installer64" | base64 | tr -d '\r\n') || return 1
    # The remote sudo sees a real TTY and reads its own password there. No password is stored.
    # The encoded script is a command argument, not stdin, so sudo can use the terminal.
    command="sudo -p '[sudo] Password for %u: ' -- /bin/sh -c 'src=\$(printf %s $payload64 | base64 -d) || exit 1; test -n \"\$src\" || exit 1; exec /bin/sh -c \"\$src\"'"
    ssh -S "$CONTROL_PATH" -O check -p "$PORT" -l "$USERNAME" "$DEST" >/dev/null 2>&1 || return 1
    ssh -tt -S "$CONTROL_PATH" -p "$PORT" -o ControlMaster=no \
        -o PubkeyAuthentication=no -o GSSAPIAuthentication=no -o HostbasedAuthentication=no \
        -o BatchMode=yes -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no \
        -l "$USERNAME" "$DEST" "$command"
}

prepare_new_key() {
    local i host port user key reply
    [ -t 0 ] || fail "Changing a key requires terminal confirmation."
    select_registry_target "$CLI_TARGET" || exit 1
    i=$SELECTED_INDEX
    HOST="${REG_HOSTS[i]}"; PORT="${REG_PORTS[i]}"; USERNAME="${REG_USERS[i]}"
    LOGIN_KEY="${REG_KEYS[i]}"; ALIAS="${REG_ALIASES[i]}"
    validate_connection
    CURRENT_KEY="$LOGIN_KEY"
    OLD_FP=""
    if [ -f "$CURRENT_KEY" ]; then OLD_FP=$(key_fingerprint_file "$CURRENT_KEY" || true); fi
    if [ "$DEDICATED" = 1 ] && [ -n "${SKM_EXPECTED_PATH:-}" ]; then
        [[ "$CURRENT_KEY" = "$SKM_EXPECTED_PATH" && "$OLD_FP" = "${SKM_EXPECTED_FP:-}" ]] || fail 'The selected key changed since the audit. Review this profile.'
    fi
    DEST="$HOST"; ADD_CONFIG=N; CONFIG="$HOME/.ssh/config"
    if [ -n "$ALIAS" ]; then
        validate_alias
        [ -f "$CONFIG" ] && [ ! -L "$CONFIG" ] &&
            [ "$(config_alias_occurrences)" = "1 0" ] || fail "Check the block Host $ALIAS before changing keys."
        host="$HOST"; user="$USERNAME"; port="$PORT"; key="$LOGIN_KEY"
        profile_destination "$i" || exit 1
        DEST="$host"; ADD_CONFIG=Y
        KEY="$LOGIN_KEY"
        validate_config_candidate "$CONFIG" || fail "Check current IdentityFile alias."
    fi
    say "=== Set a new key for $USERNAME@$HOST:$PORT ==="
    say "Alias: ${ALIAS:-(none)}"
    say "Current key: $LOGIN_KEY"
    say "The old key will be kept. A working sign-in method is required."
    choose_login_method
    KEY="$CLI_KEY"
    if [ "$DEDICATED" = 1 ]; then dedicated_path; fi
    if [ -z "$KEY" ]; then
        say "Enter an existing private key path or a new path to generate a pair."
        read -rp "New key path (Enter — cancel): " KEY || exit 1
    fi
    [ -n "$KEY" ] || { say "Canceled."; exit 0; }
    case "$KEY" in "~/"*) KEY="$HOME/${KEY#\~/}" ;; /*) ;; *) KEY="$PWD/$KEY" ;; esac
    [[ "$KEY" != *$'\t'* && "$KEY" != *$'\n'* && "$KEY" != *$'\r'* && "$KEY" != *.pub ]] || fail "Enter a private key path."
    [[ "$KEY" != "$CURRENT_KEY" && ! "$KEY" -ef "$CURRENT_KEY" && ! "$KEY.pub" -ef "$CURRENT_KEY" ]] || fail "Choose a different key."
    if [ -n "$OLD_FP" ] && [ -f "$KEY" ] && [ "$(key_fingerprint_file "$KEY" || true)" = "$OLD_FP" ]; then
        fail "Selected key already in use."
    fi
    config_quoted_key >/dev/null
    say "New key: $KEY"
    read -rp "Install the key and update the profile after verification? [y/N]: " reply || exit 1
    [[ "$reply" =~ ^[Yy]$ ]] || { say "Canceled."; exit 0; }
}

prepare_local_key() {
    local KEYGEN_ARGS=() KEYGEN_LABEL CREATE_KEY NO_PASS DERIVED_BODY PUBKEY LOCAL_NAME LOCAL_USER PUBKEY_LINE EXISTING_PUB PUB_BACKUP PUB_TMP
    KEYGEN_ARGS=(-t ed25519)
    KEYGEN_LABEL='ED25519'
    if system_fips_enabled; then
        KEYGEN_ARGS=(-t rsa -b 3072)
        KEYGEN_LABEL='RSA 3072 (FIPS)'
        say 'Detected FIPS mode. New keys will use RSA 3072.'
    fi
    if [ "$DEDICATED" = 1 ]; then
        [[ ! -L "$SD/keys" && ! -e "$KEY" && ! -L "$KEY" && ! -e "$KEY.pub" && ! -L "$KEY.pub" ]] || fail 'Dedicated key path already in use.'
        mkdir -p "$SD/keys"
        [ -O "$SD/keys" ] && chmod 700 "$SD/keys" || fail 'Cannot secure key directory.'
    fi
    [ ! -L "$KEY" ] || fail "Private key is a symlink; choose the original file."
    if [ ! -f "$KEY" ]; then
        [ ! -e "$KEY" ] || fail "Key path exists but is not a regular file."
        [ ! -e "$KEY.pub" ] && [ ! -L "$KEY.pub" ] || fail "Already exists $KEY.pub. Choose another path for the new pair."
        echo
        if [ "$DEDICATED" = 1 ]; then
            say "Generating $KEYGEN_LABEL identity at $KEY"
            CREATE_KEY=Y
        else
            read -rp "Generate a new key $KEYGEN_LABEL? [Y/n]: " CREATE_KEY
            CREATE_KEY=${CREATE_KEY:-Y}
        fi
        if [[ "$CREATE_KEY" =~ ^[Yy]$ ]]; then
            mkdir -p "$(dirname "$KEY")"
            if [ "$DEDICATED" = 1 ]; then
                read -rp "Generate without a passphrase? [y/N]: " NO_PASS || exit 1
                NO_PASS=${NO_PASS:-N}
            else
                read -rp "Generate a key without a passphrase? [Y/n]: " NO_PASS
                NO_PASS=${NO_PASS:-Y}
            fi
            if [[ "$NO_PASS" =~ ^[Yy]$ ]]; then
                ssh-keygen "${KEYGEN_ARGS[@]}" -f "$KEY" -N ""
            else
                ssh-keygen "${KEYGEN_ARGS[@]}" -f "$KEY"
            fi
        else
            say "Cannot continue without a key."
            exit 1
        fi
    fi

    [ ! -L "$KEY" ] && [ -f "$KEY" ] && [ -O "$KEY" ] || fail "Private key must be a regular file owned by you (not symlink)."
    chmod 600 "$KEY" || fail "Could not set permissions 600 on the private key."

    # Saving the private key hash to verify that the file stays unchanged.
    PRIVATE_HASH_BEFORE=$(file_sha256 "$KEY")

    # Isolate the setup key in a short-lived ssh-agent. The passphrase (if any)
    # is entered at ssh-add only once and then reused by all SSH operations.
    # Unlike ssh-keygen -y, ssh-add -L does not decrypt the key a second time.
    start_temporary_key_agent
    echo
    say "Checking key pair private/public..."
    DERIVED_PUB=$(ssh-add -L | awk 'NF>=2 && $1 !~ /-cert-v01@openssh\.com$/ {print; exit}')
    DERIVED_BODY=$(printf '%s\n' "$DERIVED_PUB" | awk 'NF>=2 {print $1 " " $2; exit}')
    if [[ ! "$DERIVED_BODY" =~ ^[a-zA-Z0-9@._+-]+\ [a-zA-Z0-9+/=]+$ ]]; then
        fail "Could not retrieve public key from temporary ssh-agent."
    fi

    PUBKEY="${KEY}.pub"
    [ ! -L "$PUBKEY" ] || fail "Public key is a symlink, automatic replacement disabled: $PUBKEY"
    LOCAL_NAME=$(scutil --get ComputerName 2>/dev/null || hostname -s 2>/dev/null || hostname)
    LOCAL_USER=$(id -un 2>/dev/null || echo user)
    KEY_COMMENT=$(printf '%s' "${LOCAL_USER}@${LOCAL_NAME}" | LC_ALL=C tr -c 'A-Za-z0-9._@-' '_')
    PUBKEY_LINE="$DERIVED_BODY $KEY_COMMENT"

    if [ -f "$PUBKEY" ]; then
        EXISTING_PUB=$(normalize_pub_body "$PUBKEY")
        if [ "$EXISTING_PUB" = "$DERIVED_BODY" ]; then
            say "✅ Private key and .pub match. Comment preserved."
        else
            PUB_BACKUP=$(make_backup "$PUBKEY") || fail "Could not save backup $PUBKEY"
            PUB_TMP=$(mktemp "${PUBKEY}.tmp.XXXXXXXX") || exit 1
            printf '%s\n' "$PUBKEY_LINE" > "$PUB_TMP"
            chmod 644 "$PUB_TMP"
            mv -f "$PUB_TMP" "$PUBKEY"
            say "⚠️  .pub did not match private key. Backup: $PUB_BACKUP"
            say "✅ .pub restored from private key."
        fi
    else
        PUB_TMP=$(mktemp "${PUBKEY}.tmp.XXXXXXXX") || exit 1
        printf '%s\n' "$PUBKEY_LINE" > "$PUB_TMP"
        chmod 644 "$PUB_TMP"
        mv -f "$PUB_TMP" "$PUBKEY"
        say "✅ .pub was missing and restored from private key."
    fi

    FINGERPRINT=$(pub_fingerprint "$DERIVED_BODY")
    if [ "$CLI_MODE" = new-key ] && [ "$FINGERPRINT" = "$OLD_FP" ]; then fail "Key already in use."; fi
    [[ "$FINGERPRINT" =~ ^SHA256:[A-Za-z0-9+/=]+$ ]] || fail "Invalid fingerprint of public key."
}

show_connection_summary() {
    say "Key:        $KEY"
    say "Fingerprint: $FINGERPRINT"
    say "Comment: $KEY_COMMENT"

    echo
    say "Server settings:"
    say "  Server:       $HOST"
    say "  Username: $USERNAME"
    say "  SSH port:     $PORT"
    say "  Key:         $KEY"
    say "  Fingerprint:  $FINGERPRINT"
}

authenticate_session() {
    local retry INITIAL_AGENT
    INITIAL_AGENT="$AUTH_AGENT_SOCK"
    if [ "$CLI_MODE" = new-key ]; then
        # SSH reads the initial private key directly. The temporary agent holds only the new one.
        INITIAL_AGENT=none
        while ! open_control_session; do
            say "Login failed. No server changes made."
            if [ "$LOGIN_METHOD" = auto ]; then
                choose_login_method yes
                continue
            fi
            read -rp "Try another sign-in method? [Y/n]: " retry || exit 1
            [[ "${retry:-Y}" =~ ^[Yy]$ ]] || exit 1
            choose_login_method
        done
    else
        LOGIN_METHOD=normal
        if [ "$LOGIN_KEY" != "$KEY" ]; then
            if [ "$(key_fingerprint_file "$LOGIN_KEY" || true)" = "$FINGERPRINT" ]; then
                LOGIN_KEY="$KEY"
            else
                ssh-add "$LOGIN_KEY" || fail "Could not load the initial login key."
            fi
        fi
        open_control_session || fail "Could not open SSH master session."
    fi
    echo
    say "✅ Master session open for all setup operations."

    echo
}

install_remote_key() {
    local WINDOWS_PROBE REMOTE_UID KEY_TYPE KEY_DATA KEY_TYPE_ESCAPED KEY_DATA_ESCAPED KEY_COMMENT_ESCAPED install_rc
    say "Detecting operating system..."

    REMOTE_OS=$(run_controlled_ssh /bin/sh 2>/dev/null <<'OS_PROBE' || true
uname -s
OS_PROBE
    )
    REMOTE_OS=$(printf '%s\n' "$REMOTE_OS" | tr -d '\r' | awk '/^(Linux|FreeBSD|OpenBSD|NetBSD|Darwin|DragonFly|SunOS)$/ {print; exit}')
    if [ -z "$REMOTE_OS" ]; then
        WINDOWS_PROBE=$(printf '%s' '[Console]::WriteLine("SSH_SETUP_WINDOWS")' | windows_powershell 2>/dev/null || true)
        if printf '%s\n' "$WINDOWS_PROBE" | tr -d '\r' | grep -Fxq SSH_SETUP_WINDOWS; then
            REMOTE_OS=Windows
        else
            fail "Could not detect OS: /bin/sh and Windows PowerShell unavailable."
        fi
    fi
    say "Remote OS: $REMOTE_OS"

    REMOTE_UID=""
    if [ "$REMOTE_OS" = Linux ]; then
        REMOTE_UID=$(run_controlled_ssh 'id -u') || fail 'Could not determine UID of remote account.'
        REMOTE_UID=$(printf '%s\n' "$REMOTE_UID" | tr -d '\r' | awk '/^[0-9]+$/ {print; exit}')
        [[ "$REMOTE_UID" =~ ^[0-9]+$ ]] || fail 'Remote UID unrecognized.'
        linux_audit_payload install "$FINGERPRINT" | run_controlled_ssh /bin/sh || \
            fail "Preliminary audit of Linux failed; authorized_keys unchanged."
    fi

    echo
    say "Installing public key while keeping existing keys..."

    KEY_TYPE=$(printf '%s\n' "$DERIVED_PUB" | awk '{print $1}')
    KEY_DATA=$(printf '%s\n' "$DERIVED_PUB" | awk '{print $2}')
    KEY_TYPE_ESCAPED=$(printf '%s' "$KEY_TYPE" | sed "s/'/'\\\\''/g")
    KEY_DATA_ESCAPED=$(printf '%s' "$KEY_DATA" | sed "s/'/'\\\\''/g")
    KEY_COMMENT_ESCAPED=$(printf '%s' "$KEY_COMMENT" | sed "s/'/'\\\\''/g")

    if [ "$REMOTE_OS" = Windows ]; then
        install_windows_key || fail "Could not install key on Windows."
    else
    install_rc=0
    unix_install_payload | run_controlled_ssh /bin/sh || install_rc=$?
    if [ "$install_rc" -ne 0 ]; then
        if [[ "$install_rc" = 42 || "$install_rc" = 43 ]] && [ "$REMOTE_OS" = Linux ] && [ "$REMOTE_UID" != 0 ] && linux_sudo_install; then

            say '✅ Installation via sudo completed for the original user.'
        else
            fail 'Key installation failed. Check permissions, HOME and settings sshd.'
        fi
    fi
    fi

    echo
}

verify_remote_install() {
    local LAST_VERIFY_LOG LAST_VERIFY_RC
    if [ "$CLI_MODE" != new-key ] && [ "$LOGIN_KEY" != "$KEY" ]; then
        ssh-add -d "$LOGIN_KEY" >/dev/null 2>&1 || fail "Could not exclude old key from verification."
    fi
    say "Testing a new connection using the selected key (without a password or master session)..."
    # Keep the password session alive until the independent key check succeeds.
    # Otherwise a permissions/SELinux failure can only be fixed by asking for the password again.
    if ! verify_selected_key "$DEST" "$PORT" "$USERNAME" "$KEY" "$FINGERPRINT"; then
        fail "Key installed but login unverified. Check the log SSH, key availability and requirements for MFA."

    fi
    say "✅ Server accepted the selected SSH key on a separate connection."
    if ssh -S "$CONTROL_PATH" -O exit -p "$PORT" -l "$USERNAME" "$DEST" >/dev/null 2>&1; then
        CONTROL_PATH=""
        say "✅ Master session closed."
    else
        say "⚠ Could not confirm closure of master session; will retry on exit."
    fi
}

verify_private_file() {
    local PRIVATE_HASH_AFTER
    PRIVATE_HASH_AFTER=$(file_sha256 "$KEY")
    if [ "$PRIVATE_HASH_BEFORE" != "$PRIVATE_HASH_AFTER" ]; then
        echo
        say "❌ Critical error: local private key changed during this operation!"
        say "   Before:    $PRIVATE_HASH_BEFORE"
        say "   After: $PRIVATE_HASH_AFTER"
        exit "$RC_STORE"
    fi
    say "✅ Local private key unchanged."
}

save_connection() {
    local update=no
    if [[ "$ADD_CONFIG" =~ ^[Yy]$ ]]; then update=yes; fi
    admin --save "$CLI_MODE" "$update" "$HOST" "$PORT" "$USERNAME" "$KEY" "${ALIAS:-}"
    DID_SAVE=1
    if [ "$CLI_MODE" = new-key ]; then
        say "✅ New key verified and saved for $USERNAME@$HOST:$PORT. Previous access retained."
        return 0
    fi
    say "✅ Done: SSH server $USERNAME@$HOST:$PORT added to registry."
}

# Each layer runs with errexit enabled. Do not wrap this sequence in an if-list.
verify_saved_identity() {
    local host="$HOST" port="$PORT" user="$USERNAME" key="$KEY" LAST_VERIFY_LOG LAST_VERIFY_RC
    select_registry_target "$USERNAME@$HOST:$PORT" || return 1
    [ "${REG_KEYS[SELECTED_INDEX]}" = "$KEY" ] || return 1
    profile_destination "$SELECTED_INDEX" || return 1
    say "Verifying saved profile $user@$host:$port..."
    verify_selected_key "$host" "$port" "$user" "$key" "$FINGERPRINT"
}
finish_dedicated() {
    local old keep PROFILE="$USERNAME@$HOST:$PORT"
    event_log 'Dedicated key verified' "$PROFILE" "$FINGERPRINT"
    [ "$CLI_MODE" = new-key ] || return 0
    if [ "$REMOTE_OS" = Windows ]; then say 'Previous key retained. Windows revocation is manual.'; return 0; fi
    old=$(public_blob "$CURRENT_KEY" || true); keep=$(public_blob "$KEY" || true)
    if [[ -z "$old" || -z "$keep" || "$old" = "$keep" || -z "$OLD_FP" || "$(key_fingerprint_file "$CURRENT_KEY" || true)" != "$OLD_FP" ]]; then
        say 'Previous key retained. Cannot verify both key pairs.'; return 0
    fi
    say "Previous key $OLD_FP has not been revoked."
    say 'Revocation affects every client using this key for this remote account.'
    if confirm "Revoke the previous key on $PROFILE only?"; then
        verify_saved_identity || fail 'Login unverified. Previous key retained.'
        revoke_native "$old" "$keep" "$OLD_FP"
        verify_saved_identity || fail 'Check access immediately using the remote backup.'
    fi
}
add_flow() {
    local PRIVATE_HASH_BEFORE DERIVED_PUB KEY_COMMENT FINGERPRINT REMOTE_OS=""
    if [ "$CLI_MODE" = new-key ]; then
        prepare_new_key
    else
        say '=== Add SSH server ==='
        ask_add_inputs
    fi
    prepare_local_key
    show_connection_summary
    check_changed_host_key
    authenticate_session
    install_remote_key
    verify_remote_install
    verify_private_file
    save_connection
    if [ "$DEDICATED" = 1 ]; then finish_dedicated; fi
}

# ========== Interactive pseudographic TUI: no dialog/whiptail dependency ==========


# Do not calculate frame padding with printf %-Ns: Cyrillic uses multiple bytes,
# and emoji may occupy two terminal cells. The right border is placed at an
# absolute terminal column (ANSI CHA), so every row stays aligned.
ui_reset_cursor() { if [ -t 1 ]; then printf '\033[?25h\033[?7h\033[0m'; fi; }
ui_clear() { if [ -t 1 ]; then printf '\033[2J\033[H'; fi; }
ui_wait() {
    [ -t 0 ] || return 0
    printf '\n\033[2m[Enter] Return to menu\033[0m'
    local k
    IFS= read -r k || true
}

ui_terminal_width() {
    local cols
    cols=$(tput cols 2>/dev/null) || cols=''
    if [[ ! "$cols" =~ ^[0-9]+$ ]] || [ "$cols" -lt 20 ]; then
        cols=$(stty size 2>/dev/null | awk '{print $2}') || cols=''
    fi
    if [[ ! "$cols" =~ ^[0-9]+$ ]] || [ "$cols" -lt 20 ]; then
        cols=${COLUMNS:-80}
    fi
    if [[ ! "$cols" =~ ^[0-9]+$ ]] || [ "$cols" -lt 20 ]; then cols=80; fi
    UI_WIDTH=$((cols-2))  # leave space so rightmost character never autowraps
    [ "$UI_WIDTH" -le 80 ] || UI_WIDTH=80
}

# Frame drawing: line graphics are all single-width cells; the actual menu text
# is placed independently of the right boundary. Wrapping is temporarily off.
ui_frame_line() {
    local style="$1" left right i
    case "$style" in
        top) left='┌'; right='┐' ;;
        middle) left='├'; right='┤' ;;
        bottom) left='└'; right='┘' ;;
    esac
    printf '\033[36m%s' "$left"
    for ((i=2; i<UI_WIDTH; i++)); do printf '─'; done
    printf '%s\033[0m\n' "$right"
}

ui_frame_row() {
    local label="$1" selected="${2:-0}" max_chars
    # Bash length/substrings handle the active locale's characters.
    # Keep content inside the frame even when a profile or terminal is narrow.
    max_chars=$((UI_WIDTH-6))
    if [ "${#label}" -gt "$max_chars" ]; then
        label="${label:0:$((max_chars-1))}…"
    fi
    printf '\033[36m│\033[0m'
    if [ "$selected" -eq 1 ]; then
        printf '\033[1;30;46m  %s  \033[0m' "$label"
    else
        printf '  %s' "$label"
    fi
    printf '\033[%sG\033[36m│\033[0m\n' "$UI_WIDTH"
}

# A menu key is interpreted into UI_KEY rather than relying on read's exit code.
# Bash 3.2 does not support read -t values below one second. Use -t 1
# only after an ESC byte and consume CSI/SS3 sequences one byte at a time.
# Unrecognized escape sequences never exit the menu accidentally.
ui_read_key() {
    local first='' second='' last='' ch='' i=0
    UI_KEY='unknown'
    if ! IFS= read -rsn1 first; then UI_KEY='eof'; return 0; fi
    case "$first" in
        '') UI_KEY='enter' ;;
        [qQ]) UI_KEY='back' ;;
        [1-9]) UI_KEY="$first" ;;
        $'\033')
            if ! IFS= read -rsn1 -t 1 second; then
                UI_KEY='back'  # lone Escape
                return 0
            fi
            case "$second" in
                '['|'O')
                    if ! IFS= read -rsn1 -t 1 last; then return 0; fi
                    while [[ "$last" != [A-Za-z~] ]] && [ "$i" -lt 12 ]; do
                        if ! IFS= read -rsn1 -t 1 ch; then return 0; fi
                        last="$ch"
                        i=$((i+1))
                    done
                    case "$last" in A) UI_KEY='up' ;; B) UI_KEY='down' ;; esac
                    ;;
            esac
            ;;
    esac
}

ui_menu() {
    local title="$1" i selected=0 n label footer UI_KEY="" UI_WIDTH=80
    shift
    local options=("$@")
    n=${#options[@]}
    if [[ "${ui_start:-}" =~ ^[0-9]{1,6}$ ]] && [ "$ui_start" -lt "$n" ]; then selected="$ui_start"; fi
    if [ ! -t 0 ] || [ ! -t 1 ]; then
        printf '\n%s\n' "$title"
        for ((i=0;i<n;i++)); do printf '%2d) %s\n' "$((i+1))" "${options[i]}"; done
        read -rp 'Selection (0 to go back): ' MENU_PICK || MENU_PICK=0
        [[ "$MENU_PICK" =~ ^[0-9]+$ ]] || MENU_PICK=0
        [ "$MENU_PICK" -le "$n" ] || MENU_PICK=0
        return 0
    fi
    ui_terminal_width
    if [ "$UI_WIDTH" -lt 57 ]; then
        footer='↑↓ Move   Enter Select   Q Back'
    else
        footer='↑/↓ Move   Enter Select   1–9 Shortcuts   Esc/Q Back'
    fi
    local rows top=0
    rows=$(stty size 2>/dev/null | awk '{print $1}' || true)
    if [[ ! "$rows" =~ ^[1-9][0-9]*$ ]]; then rows=$(tput lines 2>/dev/null || true); fi
    [[ "$rows" =~ ^[1-9][0-9]*$ ]] || rows=24
    rows=$((rows-7))
    [ "$rows" -gt 0 ] || rows=1
    while :; do
        if ((selected<top)); then top=$selected; fi
        if ((selected>=top+rows)); then top=$((selected-rows+1)); fi
        ui_clear
        printf '\033[?25l\033[?7l' # hide cursor, disable autowrap while drawing
        ui_frame_line top
        ui_frame_row "$title"
        ui_frame_line middle
        for ((i=top;i<n && i<top+rows;i++)); do
            label="${options[i]}"
            if [ "$i" -eq "$selected" ]; then
                ui_frame_row "> $((i+1)). $label" 1
            else
                ui_frame_row "  $((i+1)). $label" 0
            fi
        done
        ui_frame_line middle
        ui_frame_row "$footer"
        ui_frame_line bottom
        printf '\033[?7h\033[?25h' # restore wrapping and cursor while reading
        [ -z "$STATUS" ] || printf '\n%s\n' "$STATUS"
        ui_read_key
        case "$UI_KEY" in
            enter) MENU_PICK=$((selected+1)); return 0 ;;
            back|eof) MENU_PICK=0; return 0 ;;
            up) selected=$(((selected+n-1)%n)) ;;
            down) selected=$(((selected+1)%n)) ;;
            [1-9])
                if [ "$UI_KEY" -le "$n" ]; then MENU_PICK="$UI_KEY"; return 0; fi ;;
        esac
    done
}

# Same renderer for every single-choice prompt. Keep numeric stdin for scripts.
ui_choose() {
    local MENU_PICK=0 total=$# cancel=77
    case "$1" in "SSH AGENT"|"SELECT BACKUP"|"RESTORE PROFILE"|"KEY TYPE") cancel=78 ;; esac
    ui_menu "$@" '← Back'
    if (( MENU_PICK==0 || MENU_PICK>=total )); then
        if [ "${SKM_UI_CHILD:-}" = 1 ]; then exit "$cancel"; fi
        return 1
    fi
    REPLY="$MENU_PICK"
    if [ -t 0 ] && [ -t 1 ]; then ui_clear; printf '%s\n\n' "$1"; fi
}
ui_task() {
    local rc=0
    ui_clear
    while :; do
        rc=0
        SKM_UI_CHILD=1 "$BASH" "${BASH_SOURCE[0]}" "$@" || rc=$?
        [ "$rc" = 78 ] || break
    done
    if [ "$rc" != 77 ]; then ui_wait; fi
}
ui_tools() {
    local action
    while :; do
        ui_menu 'TOOLS' 'SSH key management' 'Backup and restore' 'Import and export' 'Activity history' 'Audit shared SSH keys' 'Migrate to dedicated keys' '← Back'
        case "$MENU_PICK" in
            1) action=--keys ;; 2) action=--backups ;; 3) action=--exchange ;; 4) action=--history ;; 5) action=--key-audit ;; 6) action=--migrate-keys ;; *) return 0 ;;
        esac
        ui_task "$action"
    done
}

ui_run_cli() {
    "$BASH" "${BASH_SOURCE[0]}" "$@"
}

ui_show_list() {
    local i option choices=() ids=() query="" entry idx
    while :; do
        read_registry || return 1
        choices=(); ids=()
        while read -r idx entry; do
            [[ "$idx" =~ ^[0-9]+$ ]] || continue
            ids[${#ids[@]}]=$((idx-1))
            choices[${#choices[@]}]="$entry"
        done < <(admin --find "$query")
        choices[${#choices[@]}]='Search profiles and tags'
        choices[${#choices[@]}]='← Back to main menu'
        ui_menu "SERVERS (${#ids[@]})  $query" "${choices[@]}"
        if [ "$MENU_PICK" -eq 0 ] || [ "$MENU_PICK" -gt "$((${#ids[@]}+1))" ]; then return 0; fi
        if [ "$MENU_PICK" -gt "${#ids[@]}" ]; then
            read -rp "Search (Enter to clear, ★ for favorites): " query || return 0
            continue
        fi
        i=${ids[MENU_PICK-1]}
        local selected_target="${REG_USERS[i]}@${REG_HOSTS[i]}:${REG_PORTS[i]}"
        local operation=""
        ui_menu "SERVER • $selected_target" 'Connect via SSH' 'Test SSH key' 'Edit profile and alias' 'Set a new key' 'Rotate key and optionally revoke the old key' 'Diagnose connection' 'Linux audit' 'Activity history' 'Duplicate profile' 'Diagnostics and report' 'Delete server' '← Back' 
        case "$MENU_PICK" in
            1) operation=--connect ;; 2) operation=--check ;; 3) operation=--edit ;;
            4) operation=--new-key ;; 5) operation=--rotate ;; 6) operation=--diagnose ;;
            7) operation=--audit ;; 8) operation=--history ;; 9) operation=--duplicate ;;
            10) operation=--report ;; 11) operation=--delete ;; *) continue ;;
        esac
        ui_clear
        ui_run_cli "$operation" "$selected_target" || true
        ui_wait
    done
}

ui_pick_profile() {
    local action="$1" i title option choices=()
    read_registry || return 1
    if [ "${#REG_HOSTS[@]}" -eq 0 ]; then say "No saved profiles."; ui_wait; return 0; fi
    for ((i=0;i<${#REG_HOSTS[@]};i++)); do
        option="${REG_USERS[i]}@${REG_HOSTS[i]}:${REG_PORTS[i]}"
        [ -n "${REG_ALIASES[i]}" ] && option="$option  [${REG_ALIASES[i]}]"
        choices[${#choices[@]}]="$option"
    done
    choices[${#choices[@]}]='← Back'
    case "$action" in diagnose) title="DIAGNOSTICS • Select server" ;; remove) title="REMOVE • Select profile" ;; esac
    ui_menu "$title" "${choices[@]}"
    if [ "$MENU_PICK" -eq 0 ] || [ "$MENU_PICK" -gt "${#REG_HOSTS[@]}" ]; then return 0; fi
    i=$((MENU_PICK-1))
    local t="${REG_USERS[i]}@${REG_HOSTS[i]}:${REG_PORTS[i]}"
    ui_clear
    case "$action" in
        diagnose) ui_run_cli --diagnose "$t" || true ;;
        remove) ui_run_cli --delete "$t" || true ;;
    esac
    ui_wait
}

ui_main() {
    [ -t 0 ] && [ -t 1 ] || { say 'The menu requires an interactive terminal. Use --help for CLI.'; return 2; }
    local action=""
    trap ui_reset_cursor EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    while :; do
        ui_menu "SSH KEY MANAGER  •  v$VERSION" \
            'Add SSH server' \
            'Manage servers' \
            'Server status and checks' \
            'Diagnose connection' \
            'Remove server' \
            'Preview changes (dry run)' \
            'Help and CLI reference' \
            'Tools' \
            'Exit'

        case "$MENU_PICK" in
            1) ui_clear; ui_run_cli --add || { [ "$?" = 3 ] || say '❌ Setup incomplete.'; }; ui_wait ;;
            2) ui_show_list ;;
            3) ui_task --dashboard ;;
            4) ui_pick_profile diagnose ;;
            5) ui_pick_profile remove ;;
            6) ui_clear; ui_run_cli --dry-run || true; ui_wait ;;
            7) ui_clear; show_help; ui_wait ;;
            8) ui_tools ;;

            9|0) ui_clear; say "Goodbye."; return 0 ;;
        esac
    done
}

show_help() {
    cat <<EOF_HELP
SSH Key Manager v$VERSION
Use ↑/↓ to move, Enter to select, Esc or Q to go back.
Numbers 1–9 are optional shortcuts. Long lists scroll automatically.

SERVERS
  --tui                       Open the main menu (default)
  --add                       Add server (dedicated key by default, --key for reuse)
  --list                      List saved profiles
  --find [TEXT]               Search profiles and tags (★ for favorites)
  --connect NAME              Connect via SSH
  --edit NAME                 Edit connection details, alias and tags
  --duplicate NAME            Copy a profile
  --new-key NAME [--key PATH] Install and verify a new key
  --rotate NAME               Rotate a key, optionally revoke the old one on Unix
  --remove NAME               Remove only the local registry entry
  --delete NAME               Choose which local and remote items to remove
  --dry-run                   Preview setup without connecting or writing

CHECKS AND TOOLS
  --check [NAME]              Test one or all saved keys
  --diagnose NAME             Troubleshoot one connection (Manage servers > Diagnose connection)
  --audit NAME                Inspect Linux SSH settings without changing them
  --dashboard [status|tcp|full|both] [workers] [timeout]
  --report NAME               Run diagnostics and optionally save a redacted report
  --keys                      Manage local keys and the SSH agent
  --dedicated                 Generate a unique identity in ~/.ssh/keys with --add
                              or --new-key NAME. Preview with --dry-run.
  --key-audit                 Group local profiles by SHA-256 fingerprint, offline
  --migrate-keys              Select profiles and migrate one at a time
                              with separate confirmation for remote revocation
  --backups                   Compare, restore or roll back local settings
  --exchange                  Open the import and export menu
  --import FILE               Read CSV, TSV, JSON or ~/.ssh/config
  --export FILE               Save profiles as CSV, TSV or JSON without key contents
  --history [user@host:port]  View activity history
  --self-test                 Run offline tests in a temporary directory
  --help                      Show this reference

NAME accepts a profile number, alias or user@host:port.
JSON must be a UTF-8 array with host, port, user and key in each object.
Restore affects the local registry, metadata and SSH config only.
When changing keys, verify access before revoking the old key.
If a server fingerprint changes, verify it before updating known_hosts.

EXAMPLES
  --add --host prod.example --user root --port 2222 --key ~/.ssh/id_ed25519 --alias prod
  --add --host win.example --user 'MART\\cluster' --alias win
  --dry-run --host prod.example --login-key ~/.ssh/old_key

REQUIREMENTS
  Bash, OpenSSH and system tools. No local Python required.
  Ubuntu: sudo apt install openssh-client coreutils diffutils gawk hostname
  Rocky Linux: sudo dnf install openssh-clients coreutils diffutils gawk hostname
  FIPS mode uses RSA 3072. Windows OpenSSH requires Windows PowerShell.
  Only optional Linux permission repair needs remote Python 3, runuser,
  getent and base64. Installing packages requires separate confirmation.
  MFA and sudo prompts may still appear.

EXIT CODES
  0 Done or canceled   1 Operation failed   2 Invalid arguments
  3 Key installed but profile unchanged     4 Lock busy or unknown
  5 Storage or rollback error               6 Missing dependency
  130 Interrupted      143 Terminated

EOF_HELP
}

usage_error() { printf '%s\n' "$*" >&2; exit "$RC_USAGE"; }
parse_args() {
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --tui) CLI_MODE=tui ;;
            --add) CLI_MODE=add ;;
            --dedicated) DEDICATED=1 ;;
            --list) CLI_MODE=list ;;
            --check)
                CLI_MODE=check
                if [ "${2:-}" != '' ] && [[ "$2" != --* ]]; then CLI_TARGET="$2"; shift; fi ;;
            --diagnose|--audit|--remove|--new-key)
                CLI_MODE=${1#--}
                [ "$#" -ge 2 ] && [[ "$2" != --* ]] || usage_error "$1 requires a name, user@host:port or profile number."
                CLI_TARGET="$2"; shift ;;
            --dry-run) CLI_MODE=dry-run ;;
            --host|--user|--port|--key|--alias|--login-key)
                [ "$#" -ge 2 ] || usage_error "Missing value for $1"
                case "$1" in
                    --host) CLI_HOST="$2" ;; --user) CLI_USER="$2" ;;
                    --port) CLI_PORT="$2" ;; --login-key) CLI_LOGIN_KEY="$2" ;; --key) CLI_KEY="$2" ;; --alias) CLI_ALIAS="$2" ;;
                esac
                shift ;;
            --help|-h) CLI_MODE=help ;;
            *) usage_error "Unknown option: $1. Use --help." ;;
        esac
        shift
    done
}

# Native administration. Never load a data file as shell code.
prompt() {
    local label="$1" def="${2:-}" answer
    printf '%s%s → ' "$label" "${def:+ [$def]}" >&2
    IFS= read -r answer || return 130
    REPLY=${answer:-$def}
    [ "$REPLY" != - ] || REPLY=""
    [[ "$REPLY" != *[[:cntrl:]]* ]] || usage_error "Invalid control character."
}
confirm() {
    local answer
    printf '%s [y/N] ' "$1" >&2
    IFS= read -r answer || return 1
    [[ "$answer" = y || "$answer" = Y || "$answer" = yes || "$answer" = YES ]]
}
absolute_path() {
    case "$1" in
        "") usage_error 'Path required.' ;;
        "~/"*) REPLY="$HOME/${1#\~/}" ;;
        /*) REPLY="$1" ;;
        *) REPLY="$PWD/$1" ;;
    esac
    [[ "$REPLY" != *[[:cntrl:]]* ]] || usage_error 'Invalid path.'
}
store_error() { say "Storage error. $*" >&2; exit 5; }
busy() { say "$*" >&2; exit 4; }
init_store() {
    local p
    for p in "$SD" "$BASE" "$ARCH"; do
        [ ! -L "$p" ] || store_error "Directory is a symbolic link $p"
        mkdir -p "$p" || store_error "$p"
        [ -O "$p" ] || store_error "Directory owned by another user $p"
    done
    chmod 700 "$BASE" "$ARCH" || store_error "$BASE"
    for p in "$REGISTRY" "$META" "$EVENTS" "$BASE/status.tsv" "$BASE/keep" "$BASE/age"; do
        [[ ! -L "$p" && ( ! -e "$p" || ( -f "$p" && -O "$p" ) ) ]] || store_error "$p"
    done
}
event_log() {
    local text="$*"
    [[ "$text" != *[[:cntrl:]]* ]] || return 0
    printf '%s\t%s\t%s\t%s\n' "$(date '+%Y-%m-%dT%H:%M:%S')" "$1" "${2:-}" "${3:-OK}" >> "$EVENTS"
}
disk_file() {
    case "$1" in
        reg) REPLY="$REGISTRY" ;;
        cfg) REPLY="$SD/config" ;;
        meta) REPLY="$META" ;;
        *) store_error 'Invalid file type' ;;
    esac
}
digest_file() {
    [ ! -L "$1" ] || return 1
    if [ ! -e "$1" ]; then echo absent; return; fi
    [ -f "$1" ] || return 1
    if command -v sha256sum >/dev/null; then sha256sum < "$1"
    elif command -v shasum >/dev/null; then shasum -a 256 < "$1"
    elif command -v openssl >/dev/null; then openssl dgst -sha256 < "$1"
    else return 1; fi | awk '{for(i=1;i<=NF;i++) if(length($i)==64 && $i~/^[0-9a-fA-F]+$/){print $i;ok=1}} END{exit !ok}'
}
manifest() {
    local name sum
    for name in reg cfg meta; do
        sum=$(digest_file "$1/$name") || return 1
        printf '%s %s\n' "$name" "$sum"
    done
}
capture() {
    local name
    mkdir "$1" || return 1
    for name in reg cfg meta; do
        disk_file "$name"
        [[ ! -L "$REPLY" && ( ! -e "$REPLY" || -f "$REPLY" ) ]] || return 1
        if [ -f "$REPLY" ]; then cp "$REPLY" "$1/$name" || return 1; chmod 600 "$1/$name" || return 1; fi
    done
    manifest "$1" > "$1/sums"
}
valid_copy() {
    [ -d "$1" ] && [ ! -L "$1" ] && [ -f "$1/sums" ] && [ ! -L "$1/sums" ] &&
        manifest "$1" | cmp -s - "$1/sums"
}
restore_one() {
    local src="$1" dest="$2" temp
    [[ ! -L "$dest" && ( ! -e "$dest" || -f "$dest" ) ]] || return 1
    if [ ! -f "$src" ]; then rm -f "$dest"; return; fi
    temp=$(mktemp "$dest.skm.XXXXXXXX") || return 1
    if ! cp "$src" "$temp" || ! chmod 600 "$temp" || ! mv -f "$temp" "$dest"; then rm -f "$temp"; return 1; fi
}
rollback_files() {
    local n old new actual
    [[ ! -e "$PENDING" && ! -L "$PENDING" ]] && return 0
    [ -d "$PENDING" ] || return 1
    [ ! -L "$PENDING" ] && valid_copy "$PENDING/before" && valid_copy "$PENDING/after" || return 1
    for n in cfg reg meta; do
        old=$(digest_file "$PENDING/before/$n") || return 1
        new=$(digest_file "$PENDING/after/$n") || return 1
        [ "$old" != "$new" ] || continue
        disk_file "$n"
        actual=$(digest_file "$REPLY") || return 1
        if [ "$actual" != "$old" ]; then
            [ "$actual" = "$new" ] || { say "External change detected $REPLY. Rollback stopped." >&2; return 1; }
            restore_one "$PENDING/before/$n" "$REPLY" || return 1
        fi
    done
    mv "$PENDING" "$WORK/recovered.$RANDOM" || return 1
    say "Local files restored." >&2
}
native_cleanup() {
    local code=$? p
    trap '' INT TERM
    if [ -n "${JOBS_ACTIVE:-}" ]; then
        for p in $(jobs -p); do kill "$p" 2>/dev/null || true; done
    fi
    if [ "${OWN_LOCK:-0}" = 1 ] && [ "$(cat "$LOCK/id" 2>/dev/null || true)" = "$TOKEN" ]; then
        rollback_files || { say "Journal retained $PENDING" >&2; code=5; }
        rm -f "$LOCK/id" "$LOCK/owner.tsv"
        rmdir "$LOCK" 2>/dev/null || true
    fi
    if [ -n "${WORK:-}" ] && [[ "$WORK" = "$BASE"/job.* ]]; then rm -rf "$WORK"; fi
    return "$code"
}
take_lock() {
    local node pid machine stale
    [ "$OWN_LOCK" != 1 ] || return 0
    node=$(hostname) || return 4
    if ! mkdir "$LOCK" 2>/dev/null; then
        local owner record p
        [[ ! -L "$LOCK" && -d "$LOCK" && -O "$LOCK" ]] || busy "Unknown owner $LOCK"
        if [[ -f "$LOCK/owner.tsv" && ! -L "$LOCK/owner.tsv" ]]; then
            owner="$LOCK/owner.tsv"
            record=$(cat "$owner") || busy 'Could not read lock'
        else busy "Missing owner information $LOCK"; fi
        IFS=$'\t' read -r pid machine <<< "$record"
        [ "$record" = "$pid"$'\t'"$machine" ] || busy 'Invalid lock record.'
        [[ "$pid" =~ ^[1-9][0-9]{0,8}$ && "$machine" = "$node" ]] || busy 'Lock from another computer or invalid PID'
        if kill -0 "$pid" 2>/dev/null || ps -p "$pid" >/dev/null 2>&1; then busy "Operation already running, PID $pid"; fi
        mkdir "$LOCK/reclaim" 2>/dev/null || busy 'Lock check already in progress'
        for p in "$LOCK"/* "$LOCK"/.[!.]* "$LOCK"/..?*; do
            [[ -e "$p" || -L "$p" ]] || continue
            if [[ "$p" != "$owner" && "$p" != "$LOCK/reclaim" && "$p" != "$LOCK/id" ]]; then
                rmdir "$LOCK/reclaim"; busy 'Unexpected files in lock directory'
            fi
        done
        p=$(cat "$owner" || true)
        [ "$p" = "$record" ] || { rmdir "$LOCK/reclaim"; busy 'Lock owner changed'; }
        stale="$WORK/stale"
        mv "$LOCK" "$stale" && mkdir "$LOCK" || busy 'Lock conflict'
        say "Removed stale lock PID $pid." >&2
    fi
    printf '%s\n' "$TOKEN" > "$LOCK/id"
    OWN_LOCK=1
    printf '%s\t%s\n' "$$" "$node" > "$LOCK/owner.tsv"
    rollback_files || store_error "Check journal $PENDING"
}
start_change() {
    take_lock
    capture "$WORK/before" || store_error 'Could not read current files.'
    cp -R "$WORK/before" "$WORK/after"
    BEFORE="$WORK/before"; AFTER="$WORK/after"
}
snapshot() {
    local source="$1" dest keep=10 count=0 p tmpdir
    if [ -f "$BASE/keep" ]; then keep=$(cat "$BASE/keep"); fi
    [[ "$keep" =~ ^[1-9][0-9]{0,2}$ ]] || keep=10
    tmpdir=$(mktemp -d "$ARCH/.copy.XXXXXXXX") || return 1
    dest="$ARCH/$(date '+%Y%m%d-%H%M%S')-$$-$RANDOM"
    cp -R "$source/." "$tmpdir/" && valid_copy "$tmpdir" && mv "$tmpdir" "$dest" || return 1
    say "Backup $dest"
    while IFS= read -r p; do
        [[ "$p" =~ ^[0-9]{8}-[0-9]{6}-[0-9]+-[0-9]+$ ]] || continue
        count=$((count+1))
        if [ "$count" -gt "$keep" ] && [ "$ARCH/$p" != "$dest" ] && valid_copy "$ARCH/$p"; then
            rm -f "$ARCH/$p/"{reg,cfg,meta,sums}; rmdir "$ARCH/$p" 2>/dev/null || true
        fi
    done < <(ls -1t "$ARCH")
}
show_changes() {
    local n a b
    for n in cfg reg meta; do
        a="$1/$n"; b="$2/$n"
        [ -f "$a" ] || a=/dev/null
        [ -f "$b" ] || b=/dev/null
        diff -u "$a" "$b" || [ "$?" = 1 ] || return 1
    done
}
commit_files() {
    local n expected actual a b
    [ "$OWN_LOCK" = 1 ] && valid_copy "$BEFORE" || store_error 'Original state missing.'
    manifest "$AFTER" > "$AFTER/sums" || store_error 'Checksum verification failed.'
    cmp -s "$BEFORE/sums" "$AFTER/sums" && return 0
    if [ -f "$AFTER/reg" ]; then
        awk -F '\t' 'NF && (NF<4||NF>5||seen[$1,$2,$3]++||($5!="" && names[tolower($5)]++)){exit 1}' "$AFTER/reg" || store_error 'Invalid or duplicate profile.'
    fi
    if [ -f "$AFTER/cfg" ] && ! cmp -s "$BEFORE/cfg" "$AFTER/cfg"; then
        ssh -G -F "$AFTER/cfg" localhost >/dev/null 2>&1 || store_error 'Invalid configuration for SSH.'
    fi
    capture "$WORK/check" && cmp -s "$WORK/check/sums" "$BEFORE/sums" || store_error 'External edit detected. Retry.'
    snapshot "$BEFORE" || store_error 'Backup failed.'
    mkdir "$WORK/txn" && cp -R "$BEFORE" "$AFTER" "$WORK/txn/" &&
        [ ! -e "$PENDING" ] && mv "$WORK/txn" "$PENDING" || store_error 'Transaction journal.'
    for n in cfg reg meta; do
        a=$(digest_file "$BEFORE/$n") || store_error "$n"
        b=$(digest_file "$AFTER/$n") || store_error "$n"
        [ "$a" != "$b" ] || continue
        disk_file "$n"
        [ "$(digest_file "$REPLY")" = "$a" ] && restore_one "$AFTER/$n" "$REPLY" || store_error "$n"
    done
    if [ "${DEDICATED:-0}" = 1 ] && [ -n "${FINGERPRINT:-}" ]; then
        verify_saved_identity || { say 'Saved login failed. Rolling back local files. The new public key may remain on the server.' >&2; exit 3; }
    fi
    capture "$WORK/end" && cmp -s "$WORK/end/sums" "$AFTER/sums" || store_error 'Final files differ.'
    mv "$PENDING" "$WORK/done" || store_error 'Could not finish writing.'
}


load_profile() {
    select_registry_target "$1" || exit 1
    local i=$SELECTED_INDEX
    HOST=${REG_HOSTS[i]}; PORT=${REG_PORTS[i]}; USERNAME=${REG_USERS[i]}
    KEY=${REG_KEYS[i]}; ALIAS=${REG_ALIASES[i]}
    PROFILE="$USERNAME@$HOST:$PORT"
    validate_record
}
validate_record() {
    validate_connection
    [ -z "$ALIAS" ] || validate_alias
    [[ "$KEY" = /* && "$KEY" != *[[:cntrl:]]* && "$KEY" != *'$'* ]] || usage_error 'Invalid key path'
    config_quoted_key >/dev/null
}
# Replace only the named standalone Host section. Keep its extra directives.
stage_alias() {
    local old="$1" new="$ALIAS" src="$AFTER/cfg" quoted counts found shared current
    [ -f "$src" ] || : > "$src"
    local CONFIG="$src"
    if [ -n "$new" ]; then
        counts=$(config_alias_occurrences)
        read -r found shared <<< "$counts"
        [ "$shared" = 0 ] && [ "$found" -le 1 ] || store_error 'Shared or duplicate Host.'
        if [ "$found" = 1 ]; then
            if [ "$old" = @ ]; then old="$new"
            elif [ "$old" != "$new" ]; then store_error 'Alias already taken.'; fi
        fi
    fi
    if [ "$old" = @ ]; then old=""; fi
    if [ -n "$old" ]; then
        counts=$(ALIAS="$old" config_alias_occurrences)
        [ "$counts" = '1 0' ] || store_error 'Original Host missing or ambiguous.'
    fi
    quoted=$(config_quoted_key)
    SKM_KEY="$quoted" SKM_USER="$USERNAME" awk -v old="$old" -v new="$new" -v h="$HOST" -v p="$PORT" '
    function insert_block(){
        done=1
        if(new=="")return
        print "Host " new
        print "    HostName " h
        print "    User " ENVIRON["SKM_USER"]
        print "    Port " p
        print "    IdentityFile " ENVIRON["SKM_KEY"]
        print "    IdentitiesOnly yes"
    }
    {
        line=$0
        sub(/^[[:space:]]+/,"",line);sub(/[[:space:]]*#.*/,"",line)
        sub(/[[:space:]]*=[[:space:]]*/," ",line);gsub(/"/,"",line)
        split(line,f,/[[:space:]]+/); kw=tolower(f[1])
        if(kw=="host"||kw=="match"){
            if(!done && old=="")insert_block()
            active=(kw=="host" && old!="" && tolower(f[2])==tolower(old))
            if(active){insert_block();next}
        }
        if(active && kw=="identityfile" && ++ids>1)exit 2
        if(active && kw~/^(hostname|port|user|identityfile|identitiesonly)$/)next
        if(active && new=="" && kw!="")exit 2
        print
    }
    END{if(!done && old=="")insert_block();if(!done)exit 2}' "$src" > "$WORK/edited" || store_error 'Nonstandard block Host. Automatic update stopped.'
    mv "$WORK/edited" "$src"
    if [ -n "$new" ]; then validate_config_candidate "$src" || store_error 'Final alias settings do not match.'; fi
}
stage_row() {
    local drop="$1" remove="$2" movealias="${3:-no}" line
    [ -f "$AFTER/reg" ] || : > "$AFTER/reg"
    DROP="$drop" awk -F '\t' -v a="$ALIAS" -v move="$movealias" 'BEGIN{OFS=FS}
        NF && ($3 "@" $1 ":" $2)!=ENVIRON["DROP"]{
            if(move=="yes" && a!="" && tolower($5)==tolower(a))$5=""
            print
        }' "$AFTER/reg" > "$WORK/rows"
    if [ "$remove" != yes ]; then
        printf '%s\t%s\t%s\t%s\t%s\n' "$HOST" "$PORT" "$USERNAME" "$KEY" "$ALIAS" >> "$WORK/rows"
    fi
    mv "$WORK/rows" "$AFTER/reg"
}
stage_meta() {
    local drop="$1" ident="$2"
    [ -f "$AFTER/meta" ] || : > "$AFTER/meta"
    DROP="$drop" NAME="$ident" awk -F '\t' '$1!=ENVIRON["DROP"] && $1!=ENVIRON["NAME"]' "$AFTER/meta" > "$WORK/info"
    if [ -n "$ident" ]; then printf '%s\t%s\t%s\t%s\t%s\n' "$ident" "$3" "$4" "$5" "$6" >> "$WORK/info"; fi
    mv "$WORK/info" "$AFTER/meta"
}
save_native() {
    local mode="$1" update="$2" HOST="$3" PORT="$4" USERNAME="$5" KEY="$6" ALIAS="$7" target saved existing
    target="$USERNAME@$HOST:$PORT"
    validate_record
    if [ "$mode" = remove ]; then
        stage_row "$target" yes; stage_meta "$target" ""
    else
        if [ "$update" = yes ] && [ -n "$ALIAS" ]; then
            existing="0 0"
            if [ -f "$BEFORE/cfg" ]; then existing=$(CONFIG="$BEFORE/cfg" config_alias_occurrences); fi
            stage_alias @
            if ! cmp -s "$BEFORE/cfg" "$AFTER/cfg"; then
                show_changes "$BEFORE" "$AFTER"
                if [ "$existing" = '1 0' ] && ! confirm "Update existing alias '$ALIAS'?"; then
                    say 'Profile and alias unchanged.'; return 3
                fi
            fi
        else
            ALIAS=""
            if [ -f "$BEFORE/reg" ]; then
                ALIAS=$(TARGET="$target" K="$KEY" awk -F '\t' '($3 "@" $1 ":" $2)==ENVIRON["TARGET"] && $4==ENVIRON["K"]{print $5}' "$BEFORE/reg")
            fi
        fi
        stage_row "$target" no yes
    fi
    commit_files
    if [ -n "$ALIAS" ] && [ "$mode" != remove ]; then say "Connect with: ssh $ALIAS"; fi
}
# Join by user@host:port. Empty TSV columns must remain distinct.
combined_rows() {
    local r="${1:-$REGISTRY}" m="${2:-$META}"
    [ -f "$r" ] || return 0
    [ -f "$m" ] || m=/dev/null
    awk -F '\t' 'BEGIN{OFS=FS} FILENAME==ARGV[1]{info[$1]=$2 FS $3 FS $4 FS $5;next}
        NF{id=$3 "@" $1 ":" $2;print $1,$2,$3,$4,$5,(id in info?info[id]:FS FS FS "false")}' "$m" "$r"
}
find_native() {
    combined_rows | QUERY="$1" awk -F '\t' '{
        text=($9=="true"?"★ ":"") $5 "  " $3 "@" $1 ":" $2 "  " $6 "  " $7 "  " $8
        if(index(tolower(text),tolower(ENVIRON["QUERY"])) || ENVIRON["QUERY"]==""){
            if($9=="true") print NR,text; else other[++n]=NR " " text
        }
    }END{for(i=1;i<=n;i++)print other[i]}'
}
edit_native() {
    local clone="$1" old desc group tags fav data new
    start_change
    load_profile "$2"
    old="$ALIAS"
    data=$(combined_rows | awk -v i="$((SELECTED_INDEX+1))" -F '\t' 'NR==i{print $6 "|" $7 "|" $8 "|" $9}' )
    desc=$(combined_rows | awk -v i="$((SELECTED_INDEX+1))" -F '\t' 'NR==i{print $6}')
    group=$(combined_rows | awk -v i="$((SELECTED_INDEX+1))" -F '\t' 'NR==i{print $7}')
    tags=$(combined_rows | awk -v i="$((SELECTED_INDEX+1))" -F '\t' 'NR==i{print $8}')
    fav=n; [[ "$data" != *'|true' ]] || fav=y
    say 'Enter keeps the value. Type a minus sign to clear a field.'
    prompt 'Host' "$HOST"; HOST="$REPLY"
    prompt 'Username' "$USERNAME"; USERNAME="$REPLY"
    prompt 'Port' "$PORT"; PORT="$REPLY"
    if [ "$clone" = --duplicate ]; then ALIAS=""; old=""; PROFILE=""; fi
    prompt 'Alias' "$ALIAS"; ALIAS="$REPLY"
    validate_record
    new="$USERNAME@$HOST:$PORT"
    prompt 'Description' "$desc"; desc="$REPLY"
    prompt 'Group' "$group"; group="$REPLY"
    prompt 'Tags' "$tags"; tags="$REPLY"
    prompt 'Favorite (y/n)' "$fav"; fav=false
    [[ "$REPLY" != [yY] ]] || fav=true
    if [ -n "$old$ALIAS" ] && [[ "$old" != "$ALIAS" || "$PROFILE" != "$new" ]]; then stage_alias "$old"; fi
    stage_row "$PROFILE" no
    stage_meta "$PROFILE" "$new" "$desc" "$group" "$tags" "$fav"
    show_changes "$BEFORE" "$AFTER"
    if confirm 'Save profile?'; then commit_files; event_log "$clone" "$new"; fi
}

# Package choices are constants. Never evaluate text supplied by an SSH server.
package_plan() {
    local manager="$1" component="$2" pkg=""
    case "$manager/$component" in
        apt/ssh) pkg=openssh-client ;;
        apt/tools) pkg="coreutils diffutils gawk hostname grep sed" ;;
        apt/repair) pkg="python3 util-linux libc-bin coreutils" ;;
        dnf/repair|yum/repair) pkg="python3 util-linux glibc-common coreutils" ;;
        dnf/ssh|yum/ssh) pkg=openssh-clients ;;
        dnf/tools|yum/tools) pkg="coreutils diffutils gawk hostname grep sed" ;;
        apk/ssh) pkg=openssh-client ;; apk/tools) pkg="coreutils diffutils gawk" ;;
        apk/repair) pkg="python3 util-linux musl-utils coreutils" ;;
        pacman/repair) pkg="python util-linux glibc coreutils" ;;
        zypper/repair) pkg="python3 util-linux glibc coreutils" ;;
        pacman/ssh|brew/ssh|zypper/ssh) pkg=openssh ;;
        pacman/tools|zypper/tools) pkg="coreutils diffutils gawk grep sed" ;;
        port/ssh) pkg=openssh ;;
        pkg/ssh) pkg=openssh-portable ;;
        *) return 6 ;;
    esac
    case "$manager" in
        apt) PLAN="apt-get install $pkg" ;;
        apk) PLAN="apk add $pkg" ;;
        pacman) PLAN="pacman -S --needed $pkg" ;;
        pkg|dnf|yum|zypper|brew|port) PLAN="$manager install $pkg" ;;
    esac
}
install_local() {
    local component="$1" reason="$2" manager="" item PLAN="" run=()
    if [ ! -t 0 ] || [ ! -t 1 ]; then say "Installation required $reason. Installation disabled in batch mode." >&2; return 6; fi
    if [ "$(uname -s)" = Darwin ]; then
        if command -v brew >/dev/null; then manager=brew
        elif command -v port >/dev/null; then manager=port; fi
    else
        for item in apt-get dnf yum zypper pacman apk pkg; do
            if command -v "$item" >/dev/null; then manager=${item%-get}; break; fi
        done
    fi
    if ! package_plan "$manager" "$component"; then
        say "Required $reason. No supported package manager. Automatic installation unavailable." >&2
        return 6
    fi
    read -r -a run <<< "$PLAN"
    if [ "$manager" != brew ] && [ "$(id -u)" != 0 ]; then
        command -v sudo >/dev/null || { say "Administrator access required. $PLAN" >&2; return 6; }
        run=(sudo "${run[@]}")
    fi
    say "Local computer • $reason" >&2
    say "Install command: ${run[*]}" >&2
    confirm 'Install these packages on this computer?' || return 6
    "${run[@]}" || { say 'Package manager failed.' >&2; return 6; }
    hash -r
}
ensure_remote_repair() {
    local result manager uid PLAN="" cmd missing
    local probe='PATH=$PATH:/usr/sbin:/sbin; export PATH; for t in python3 runuser getent base64; do command -v "$t" >/dev/null 2>&1 || exit 1; done; python3 -I -c "import sys; sys.exit(sys.version_info < (3,6))"'
    if run_controlled_ssh "$probe" </dev/null >/dev/null 2>&1; then return 0; fi
    result=$(run_controlled_ssh 'for m in apt-get dnf yum zypper pacman apk; do if command -v "$m" >/dev/null; then echo "$m"; exit; fi; done' </dev/null) || return 6
    case "$result" in apt-get|dnf|yum|zypper|pacman|apk) manager=${result%-get} ;; *) say 'Could not identify the remote package manager.' >&2; return 6 ;; esac
    package_plan "$manager" repair || return 6
    cmd="sudo $PLAN"
    say "Server $USERNAME@$HOST:$PORT. Permission repair with sudo requires Python 3, runuser, getent and base64."
    say "Remote command: $cmd"
    [ -t 0 ] && [ -t 1 ] && confirm "Install packages on server $HOST?" || return 6
    ssh -S "$CONTROL_PATH" -O check -p "$PORT" -l "$USERNAME" "$DEST" >/dev/null 2>&1 || return 6
    ssh -tt -S "$CONTROL_PATH" -o BatchMode=yes -o ControlMaster=no -o PubkeyAuthentication=no \
        -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no -p "$PORT" -l "$USERNAME" "$DEST" "$cmd" || return 6
    run_controlled_ssh "$probe" </dev/null >/dev/null 2>&1 || { say 'Remote dependencies still missing after installation.' >&2; return 6; }
}

# JSON profiles, decoded to one TSV row per record.
json_rows() {
    LC_ALL=C awk '
    function bad(){failed=1;print "JSON: error in profile " (row?row:1) ", position " i > "/dev/stderr";exit 2}
    function ws(){while(substr(s,i,1)~/[ \t\r\n]/)i++}
    function take(t){ws();if(substr(s,i++,1)!=t)bad()}
    function peek(){ws();return substr(s,i,1)}
    function hex4(  a,z,n,d){
        n=0
        for(z=0;z<4;z++){
            a=tolower(substr(s,i++,1));d=index("0123456789abcdef",a)-1
            if(d<0||a=="")bad()
            n=n*16+d
        }
        return n
    }
    function unichar(  n,lo){
        n=hex4()
        if(n>=55296 && n<=56319){
            if(substr(s,i,2)!="\\u")bad()
            i+=2;lo=hex4()
            if(lo<56320||lo>57343)bad()
            n=65536+1024*(n-55296)+lo-56320
        }else if(n>=56320&&n<=57343)bad()
        if(n<32||n==127)bad()
        if(n>65535)return sprintf("%c%c%c%c",240+int(n/262144),128+int(n/4096)%64,128+int(n/64)%64,128+n%64)
        if(n<128)return sprintf("%c",n)
        if(n<2048)return sprintf("%c%c",192+int(n/64),128+n%64)
        return sprintf("%c%c%c",224+int(n/4096),128+int(n/64)%64,128+n%64)
    }
    function str(   c,v){
        take("\"");v=""
        while(i<=length(s)){
            c=substr(s,i++,1)
            if(c=="\"")return v
            if(c=="\\"){
                c=substr(s,i++,1)
                if(c=="u")c=unichar()
                else if(c!="\\"&&c!="\""&&c!="/")bad()
            }
            if(c~/[[:cntrl:]]/)bad()
            v=v c
        }
        bad()
    }
    function field(k,    v){
        if(peek()=="\"")v=str()
        else if(k=="port" && match(substr(s,i),/^[1-9][0-9]*/)){
            v=substr(s,i,RLENGTH);i+=RLENGTH
        }else if(k=="favorite" && match(substr(s,i),/^(true|false)/)){
            v=substr(s,i,RLENGTH);i+=RLENGTH
        }else if(k~/^(alias|description|group|tags|favorite)$/ && substr(s,i,4)=="null"){
            i+=4;return ""
        }else bad()
        if(k=="favorite" && v!="true" && v!="false")bad()
        return v
    }
    function profile(   k){
        row++
        for(k in m)delete m[k]
        take("{")
        while(1){
            k=str()
            if(k in m || k!~/^(host|port|user|key|alias|description|group|tags|favorite)$/)bad()
            take(":");m[k]=field(k)
            if(peek()!=",")break
            take(",")
        }
        take("}")
        if(m["host"]==""||m["user"]==""||m["key"]==""||m["port"]!~/^[1-9][0-9]*$/||m["port"]+0>65535)bad()
        print m["host"],m["port"],m["user"],m["key"],m["alias"],m["description"],m["group"],m["tags"],(m["favorite"]=="true"?"true":"false")
    }
    BEGIN{OFS="\t"}
    NR==1{sub(/^\357\273\277/,"")}
    {s=s $0 "\n"}
    END{
        i=1;take("[")
        if(peek()!="]")while(1){
            profile()
            if(peek()!=",")break
            take(",")
        }
        take("]")
        if(peek()!="")bad()
    }' < "$1"
}
export_profiles() {
    local dest="$1" format="${1##*.}" choices="" idx
    if [ -t 0 ] && [ -t 1 ]; then
        local names=() ids=() flags=() labels=() label pos i MENU_PICK=0 ui_start=0
        while read -r idx label; do
            ids[${#ids[@]}]="$idx"; names[${#names[@]}]="$label"
        done < <(find_native "")
        while :; do
            labels=('Export all profiles' 'Export selected profiles')
            choices=""
            for ((i=0;i<${#ids[@]};i++)); do
                labels[i+2]="[${flags[i]:- }] ${names[i]}"
                if [ "${flags[i]}" = x ]; then choices="${choices}${choices:+,}${ids[i]}"; fi
            done
            ui_menu 'EXPORT • Enter toggles a profile' "${labels[@]}" '← Back'
            case "$MENU_PICK" in
                1) choices=""; break ;;
                2) if [ -n "$choices" ]; then break; fi ;;
                *) pos=$((MENU_PICK-3))
                   if ((pos<0 || pos>=${#ids[@]})); then
                       if [ "${SKM_UI_CHILD:-}" = 1 ]; then exit 78; fi
                       return 0
                   fi
                   ui_start=$((MENU_PICK-1))
                   if [ "${flags[pos]}" = x ]; then flags[pos]=""; else flags[pos]=x; fi ;;
            esac
        done
        ui_clear
    fi

    case "$format" in csv|tsv|json) ;; *) usage_error 'Specify .csv, .tsv or .json' ;; esac
    combined_rows | awk -F '\t' -v fmt="$format" -v list="$choices" '
        function quoted(s,    i,c,out){
            out="\""
            for(i=1;i<=length(s);i++){
                c=substr(s,i,1)
                if(c=="\""||c=="\\")out=out "\\"
                out=out c
            }
            return out "\""
        }
        BEGIN{
            n=split("host port user key alias description group tags favorite",fields," ")
            OFS=(fmt=="csv"?",":"\t")
            if(fmt=="json")print "["
            else {for(i=1;i<=n;i++)printf "%s%s",(i==1?"":OFS),fields[i];print ""}
        }
        list!="" && !index("," list ",","," NR ","){next}
        {
            if(NF!=9||$0~/[\r\n]/)exit 2
            if(fmt=="json"){if(count++)print ",";printf "  {"}
            for(i=1;i<=n;i++){
                x=$i
                if(fmt=="json")printf "%s%s:%s",(i==1?"":","),quoted(fields[i]),(i==9?(x=="true"?"true":"false"):quoted(x))
                else {
                    if(fmt=="csv"){
                        if(x~/^[=+@-]/)exit 2
                        gsub(/"/,"\"\"",x);x="\"" x "\""
                    }
                    printf "%s%s",(i==1?"":OFS),x
                }
            }
            if(fmt=="json")printf "}";else print ""
        }
        END{if(fmt=="json")print "\n]"}' > "$WORK/export" || fail 'Export failed. For special characters use JSON.'
    ( set -C; cat "$WORK/export" > "$dest" ) || fail 'Cannot create file. Choose a new name.'
    event_log 'Export' "$format"
    say "Saved $dest"
}
from_config() {
    local a effective k
    awk 'tolower($1)=="host" && NF==2 {gsub(/"/,"",$2);print $2}' "$SD/config" |
    while IFS= read -r a; do
        [[ "$a" != -* && "$a" != *[!A-Za-z0-9._:-]* && -n "$a" ]] || continue
        effective=$(ssh -G "$a" 2>/dev/null) || continue
        printf '%s\n' "$effective" | awk -v a="$a" 'BEGIN{OFS="\t"}
            $1=="user"{u=$2}$1=="hostname"{h=$2}$1=="port"{p=$2}
            $1=="identityfile"{sub(/^identityfile /,"");k=$0;n++}
            END{if(n==1)print h,p,u,k,a,"","","","false";else print "Skipped multiple values for IdentityFile: " a > "/dev/stderr"}'
    done
}
import_profiles() {
    local src="$1" h p u k a d g t fav id accepted=0 settings host port user key
    [ -f "$src" ] || fail 'File not found'
    case "$src" in
        "$SD/config") from_config > "$WORK/input" ;;
        *.json) json_rows "$src" > "$WORK/input" || fail 'Check syntax of JSON and profile fields. Import canceled.' ;;
        *.csv) awk '{
            sub(/\r$/,"");s="";q=0
            for(i=1;i<=length;i++){
                c=substr($0,i,1)
                if(c=="\""){if(q && substr($0,i+1,1)=="\""){s=s c;i++}else q=!q}
                else if(c=="\t")exit 1
                else s=s ((c==","&&!q)?"\t":c)
            }
            if(q)exit 1;print s
        }' "$src" > "$WORK/input" || fail 'Invalid CSV. Multiline fields are unsupported.' ;;
        *.tsv) cat "$src" > "$WORK/input" ;;
        *) usage_error 'Specify CSV, TSV, JSON or ~/.ssh/config' ;;
    esac
    awk -F '\t' 'BEGIN{OFS="\034"}{sub(/\r$/,"")} NR==1 && $1=="host"&&$2=="port"{next}
        NF{if(NF<4||NF>9)exit 1;for(i=1;i<=NF;i++)if($i~/[[:cntrl:]]/)exit 1;print $1,$2,$3,$4,$5,$6,$7,$8,$9}' "$WORK/input" > "$WORK/clean" || fail 'Check fields and delimiters.'
    start_change
    [ -f "$AFTER/reg" ] || : > "$AFTER/reg"
    while IFS=$'\034' read -r h p u k a d g t fav; do
        HOST="$h"; PORT="$p"; USERNAME="$u"; ALIAS="$a"; absolute_path "$k"; KEY="$REPLY"
        validate_record; id="$u@$h:$p"
        if TARGET="$id" awk -F '\t' -v a="$a" '($3 "@" $1 ":" $2)==ENVIRON["TARGET"] || (a!="" && tolower(a)==tolower($5)){x=1} END{exit !x}' "$AFTER/reg"; then
            say "Skipping duplicate $id"; continue
        fi
        if [ -n "$a" ] && [ "$src" != "$SD/config" ]; then
            if [ ! -f "$SD/config" ] || ! validate_config_candidate "$SD/config"; then
                say "Profile $id has no matching local alias. Importing without alias."; ALIAS=""
            fi
        fi
        stage_row "" no
        case "$fav" in true|True|1|yes) fav=true ;; *) fav=false ;; esac
        stage_meta "" "$id" "$d" "$g" "$t" "$fav"
        accepted=$((accepted+1))
    done < "$WORK/clean"
    if [ "$accepted" -gt 0 ]; then
        show_changes "$BEFORE" "$AFTER"
        if confirm "Add profiles ($accepted)?"; then commit_files; event_log Import "$accepted"; fi
    fi
}

run_manager() { "$BASH" "${BASH_SOURCE[0]}" "$@"; }
profile_ssh() {
    local host="$HOST" port="$PORT" key="$KEY" user="$USERNAME"
    profile_destination "$SELECTED_INDEX" || return 1
    local args=(-o IdentitiesOnly=yes -i "$KEY" -p "$PORT" -l "$USERNAME")
    if [ "$#" = 0 ]; then ssh "${args[@]}" "$host"
    else ssh "${args[@]}" -o StrictHostKeyChecking=yes -o ControlPath=none -T "$host" "$@"; fi
}
# Direct TCP uses the system nc if available. The fallback runs in a bounded child.
tcp_probe() {
    local pid watcher rc=0
    if command -v nc >/dev/null 2>&1; then
        nc -z -w "$SKM_TIMEOUT" "$1" "$2" </dev/null >/dev/null 2>&1
    else
        "$BASH" -c 'exec 3<>"/dev/tcp/$1/$2"' skm "$1" "$2" >/dev/null 2>&1 &
        pid=$!
        ( sleep "$SKM_TIMEOUT"; kill "$pid" 2>/dev/null || true ) & watcher=$!
        wait "$pid" || rc=1
        kill "$watcher" 2>/dev/null || true
        wait "$watcher" 2>/dev/null || true
        return "$rc"
    fi
}
profile_probe() {
    local i="$1" kind="$2" started="$SECONDS" status=""
    local h="${REG_HOSTS[i]}" p="${REG_PORTS[i]}"
    if [ "$kind" = tcp ]; then
        tcp_probe "$h" "$p" || status="No connection"
    elif ! check_profile_index "$i" "${PROBE_FP[i]:-}" </dev/null > "$WORK/log.$i" 2>&1; then status="Login unverified"
    fi
    [ -n "$status" ] || status="OK $((SECONDS-started)) s"
    printf '%s\t%s\t%s\t%s\t%s\t%s\n' "${REG_USERS[i]}@$h:$p" "$kind" "$status" "$(date '+%Y-%m-%dT%H:%M:%S')" "${REG_KEYS[i]}" "${REG_ALIASES[i]}" > "$WORK/result.$i"
}
show_status() {
    local st="$BASE/status.tsv"
    [ -f "$st" ] || st=/dev/null
    combined_rows | awk -F '\t' 'FILENAME==ARGV[1]{k=$1 FS $5 FS $6;res[k,$2]=$3;if($7!="")last[k]=$7;next}
        {id=$3 "@" $1 ":" $2;k=id FS $4 FS $5;t=res[k,"tcp"];s=res[k,"full"]
         print ++n, $5,id," TCP",t?t:"—"," SSH",s?s:"—"," Login",last[k]?last[k]:"—"
         if(t~/^OK/)nt++;if(s~/^OK/)ns++}
        END{print "Total",n+0,"• TCP",nt+0,"• SSH",ns+0}' "$st" -
}
dashboard_native() {
    local mode="${1:-menu}" parallel="${2:-5}" SKM_TIMEOUT="${3:-10}" jobs=() ids=() i j kind line pick n fails=0 stop=0 st="$BASE/status.tsv" seen=() cached=() fp
    read_registry
    n=${#REG_HOSTS[@]}
    [ "$n" -gt 0 ] || { say 'No saved profiles.'; return 0; }
    if [ "$mode" = menu ]; then
        ui_choose 'SERVER STATUS' 'Test TCP connectivity' 'Test SSH authentication' 'Run both checks' 'View saved results' || return 0
        if [ "$REPLY" = 4 ]; then show_status; return 0; fi

        case "$REPLY" in 1) mode=tcp ;; 2) mode=full ;; 3) mode=both ;; *) return 0 ;; esac
        prompt 'Concurrent checks' 5; parallel="$REPLY"
        prompt 'Timeout (seconds)' 10; SKM_TIMEOUT="$REPLY"
    fi
    case "$mode" in status) show_status; return ;; tcp|full) ;; both) mode="tcp full" ;; *) usage_error 'Specify status/tcp/full/both' ;; esac
    [[ "$parallel" =~ ^([1-9]|10)$ && "$SKM_TIMEOUT" =~ ^([1-9]|[1-5][0-9]|60)$ ]] || usage_error 'Allowed 1–10 workers and 1–60 seconds.'
    if [[ "$mode" = *full* ]]; then
        for ((i=0;i<n;i++)); do
            for ((j=0;j<${#seen[@]};j++)); do [ "${seen[j]}" != "${REG_KEYS[i]}" ] || break; done
            if [ "$j" = "${#seen[@]}" ]; then
                seen[j]="${REG_KEYS[i]}"; cached[j]=$(key_fingerprint_file "${seen[j]}" || true)
            fi
            PROBE_FP[i]="${cached[j]}"
        done
    fi
    JOBS_ACTIVE=1
    for kind in $mode; do
        i=0
        while [ "$i" -lt "$n" ]; do
            jobs=(); ids=()
            while [ "${#jobs[@]}" -lt "$parallel" ] && [ "$i" -lt "$n" ]; do
                profile_probe "$i" "$kind" </dev/null &
                jobs[${#jobs[@]}]=$!; ids[${#ids[@]}]="$i"; i=$((i+1))
            done
            for ((j=0;j<${#jobs[@]};j++)); do
                wait "${jobs[j]}" || return 1
                pick="${ids[j]}"; line=$(cat "$WORK/result.$pick")
                printf '[%d/%d] %s\n' "$((pick+1))" "$n" "$line"
                [[ "$line" = *$'\tOK '* ]] || fails=$((fails+1))
                if [ -t 0 ] && read -rsn1 -t 0 hot; then
                    if read -rsn1 hot && [ "$hot" = $'\033' ]; then stop=1; fi
                fi
            done
            [ "$stop" = 0 ] || break
        done
        [ -f "$st" ] || : > "$st"
        awk -F '\t' 'BEGIN{OFS=FS}{k=$1 FS $2;if($3~/^OK/&&$2=="full")last[k]=$4;else if($7!="")last[k]=$7
            r[k]=$1 FS $2 FS $3 FS $4 FS $5 FS $6}END{for(k in r)print r[k],last[k]}' "$st" "$WORK"/result.* > "$WORK/merged"
        mv "$WORK/merged" "$st"
        awk -F '\t' 'BEGIN{OFS=FS}{print $4,$2,$1,$3}' "$WORK"/result.* >> "$EVENTS"
        rm -f "$WORK"/result.*
        if [ "$stop" != 0 ]; then return 130; fi
    done
    JOBS_ACTIVE=""
    show_status
    say "Errors $fails"
    [ "$fails" -eq 0 ]
}
report_native() {
    local SKM_TIMEOUT=7 a b x dest
    load_profile "$1"
    a=$(key_fingerprint_file "$KEY" || true); b=$(key_fingerprint_file "$KEY.pub" || true)
    {
        date '+%Y-%m-%d %H:%M:%S'
        if [[ "$HOST" == *:* || "$HOST" =~ ^[0-9.]+$ ]]; then say 'Specified IP-address'
        elif [ -n "$(hostkey_candidates "$HOST" | sed -n '2p')" ]; then say 'DNS OK'; else say 'DNS unverified'; fi
        if tcp_probe "$HOST" "$PORT"; then say 'TCP direct OK'; else say 'No direct TCP-connection'; fi
        if [ -f "$KEY" ]; then say "Key permissions $(if [ "$(uname -s)" = Darwin ]; then stat -f %Lp "$KEY"; else stat -c %a "$KEY"; fi)"; fi
        if [ -n "$a" ] && [ "$a" = "$b" ]; then say 'Fingerprints match'; else say 'Key pair unverified'; fi
        if ssh-add -l >/dev/null 2>&1; then say 'Agent has keys'; else say 'Agent unavailable or empty'; fi
        if ssh-keygen -F "$(hostkey_target)" -f "$SD/known_hosts" >/dev/null 2>&1; then say 'Entry known_hosts found'; else say 'Entry not found'; fi
        if check_profile_index "$SELECTED_INDEX" </dev/null > "$WORK/detail" 2>&1; then x=OK; say 'SSH OK'
        else x=Error; say 'Login unverified. Check configuration, agent and requirements for MFA.'; fi
    } > "$WORK/report"
    cat "$WORK/report"
    event_log Diagnostics "$PROFILE" "$x"
    if [ "$x" != OK ] && confirm 'Run detailed diagnostics locally?'; then diagnose_profile "$PROFILE" || true; fi
    if confirm 'Save a redacted report?'; then
        prompt 'File path'; absolute_path "$REPLY"
        ( set -C; cat "$WORK/report" > "$REPLY" )
    fi
}
refs_native() {
    local k="$1" i f fp current=""
    fp=$(key_fingerprint_file "$k" || true)
    for ((i=0;i<${#REG_KEYS[@]};i++)); do
        f="${REG_KEYS[i]}"
        if [[ "$k" = "$f" || "$k" -ef "$f" ]] || { [ -n "$fp" ] && [ "$fp" = "$(key_fingerprint_file "$f" || true)" ]; }; then
            printf '%s@%s:%s\n' "${REG_USERS[i]}" "${REG_HOSTS[i]}" "${REG_PORTS[i]}"
        fi
    done
}
keys_native() {
    local mode k a f age limit=365 ts details refs perm public path
    read_registry
    ui_choose 'SSH KEY MANAGEMENT' 'View keys and usage' 'Generate a key pair' 'Verify a key pair' 'Restore a public key' 'Change passphrase' 'Find unused keys' 'Check file permissions' 'Manage SSH agent' 'Test on linked servers' || return 0
    mode="$REPLY"

    case "$mode" in
        1|6|7)
            [ ! -f "$BASE/age" ] || limit=$(cat "$BASE/age")
            [[ "$limit" =~ ^[1-9][0-9]{0,5}$ ]] || limit=365
            {
                for f in "${REG_KEYS[@]}"; do printf '%s\n' "$f"; done
                for f in "$SD"/* "$SD/keys"/*; do
                    [ -f "$f" ] && [ ! -L "$f" ] || continue
                    [[ "$f" != *[[:cntrl:]]* ]] || continue
                    if head -c 100 "$f" | grep -q 'PRIVATE KEY-----'; then printf '%s\n' "$f"; fi
                done
            } | sort -u > "$WORK/keylist"
            while IFS= read -r k; do
                [ -f "$k" ] || { say "Missing $k"; continue; }
                refs=$(refs_native "$k")
                if [ "$mode" = 6 ] && [ -n "$refs" ]; then continue; fi
                if [ "$(uname -s)" = Darwin ]; then read -r ts perm <<< "$(stat -f '%m %Lp' "$k")"
                else read -r ts perm <<< "$(stat -c '%Y %a' "$k")"; fi
                age=$(( ($(date +%s) - ts)/86400 ))
                details=$(ssh-keygen -lf "$k" 2>/dev/null | awk 'NR==1{print $2,$NF}' || true)
                printf '%s   %s   %s   %s days since last change\n' "$k" "$details" "$perm" "$age"
                if (( (8#$perm & 077) != 0 )); then say '⚠ Check key permissions'; fi
                if [ "$age" -ge "$limit" ]; then say '⚠ Check key age'; fi
                say "Profiles: ${refs:-none in registry}"
            done < "$WORK/keylist"
            if [ "$mode" = 1 ] && [ -t 0 ]; then prompt 'Key age warning threshold (days)' "$limit"; [[ "$REPLY" =~ ^[1-9][0-9]{0,5}$ ]] || usage_error 'Invalid threshold'; echo "$REPLY" > "$BASE/age"; fi
            if [ "$mode" = 7 ]; then for f in "$SD" "$SD/config" "$REGISTRY"; do if [ -e "$f" ]; then ls -ld "$f"; fi; done; fi
            return 0 ;;
        8) ui_choose 'SSH AGENT' 'List loaded keys' 'Load a key' 'Unload a key' || return 0
           a="$REPLY"
           case "$a" in 1) ssh-add -l ;; 2|3) prompt 'File'; absolute_path "$REPLY"
              if [ "$a" = 2 ]; then ssh-add "$REPLY"; else ssh-add -d "$REPLY"; fi ;; *) return 0 ;; esac
           event_log Agent "$a"; return ;;
        2|3|4|5|9) ;;
        *) return 0 ;;
    esac
    prompt 'Private key'; absolute_path "$REPLY"; k="$REPLY"
    [[ ! -L "$k" && ! -L "$k.pub" ]] || fail 'Symbolic links unsupported.'
    case "$mode" in
        2) [ ! -e "$k" ] && [ ! -e "$k.pub" ] || fail 'File already exists.'
           ui_choose 'KEY TYPE' 'Ed25519' 'RSA 4096' || return 0
           case "$REPLY" in 1) REPLY=ed25519 ;; 2) REPLY=rsa ;; esac
           case "$REPLY" in rsa) ssh-keygen -t rsa -b 4096 -f "$k" ;; ed25519) ssh-keygen -t ed25519 -f "$k" ;; *) usage_error 'Unknown algorithm' ;; esac ;;
        3|4) public=$(ssh-keygen -y -f "$k")
             if [ "$mode" = 3 ]; then
                 [ -s "$k.pub" ] && [ "$(normalize_pub_body "$k.pub")" = "$(awk '{print $1" "$2}' <<< "$public")" ] || fail 'Key pair does not match.'
                 say 'Key pair matches.'
             elif confirm 'Restore public key?'; then
                 if [ -e "$k.pub" ]; then make_backup "$k.pub"; fi
                 printf '%s\n' "$public" > "$WORK/public"; restore_one "$WORK/public" "$k.pub"
             fi ;;
        5) ssh-keygen -p -f "$k" ;;
        9) refs_native "$k" > "$WORK/refs"; while IFS= read -r f; do run_manager --check "$f" </dev/null || true; done < "$WORK/refs" ;;
    esac
    event_log "Keys $mode" ""
}

public_blob() {
    local f="$1" fp pub blob
    [ -f "$f" ] && [ -f "$f.pub" ] && [ ! -L "$f.pub" ] || return 1
    fp=$(key_fingerprint_file "$f") || return 1
    pub=$(normalize_pub_body "$f.pub") || return 1
    [[ -n "$fp" && "$fp" = "$(pub_fingerprint "$pub")" ]] || return 1
    blob=${pub#* }
    [[ "$blob" =~ ^[A-Za-z0-9+/=]+$ ]] || return 1
    printf '%s\n' "$blob"
}
revoke_native() {
    local old="$1" keep="$2" oldfp="$3" answer
    [[ "$old" =~ ^[A-Za-z0-9+/=]+$ && "$old" != "$keep" && "$keep" != *[!A-Za-z0-9+/=]* ]] || fail 'Public key unverified.'
    say "Revoke key $oldfp on $PROFILE. You may lose access."
    prompt "To confirm, type $PROFILE"
    [ "$REPLY" = "$PROFILE" ] || fail 'Canceled.'
    {
        printf "old='%s'\nkeep='%s'\n" "$old" "$keep"
        cat <<'REVOKE_SH'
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
REVOKE_SH
    } | profile_ssh /bin/sh || fail 'Key revocation unverified.'
    event_log 'Revoke key' "$PROFILE"
}
rotate_native() {
    local old keep fp saved oldpath
    load_profile "$1"; saved="$PROFILE"; oldpath="$KEY"
    old=$(public_blob "$KEY" || true); fp=$(key_fingerprint_file "$KEY" || true)
    if ! run_manager --check "$saved"; then confirm 'Continue with a different sign-in method?' || return 0; fi
    run_manager --new-key "$saved"
    load_profile "$saved"
    if [ "$KEY" = "$oldpath" ]; then return 0; fi
    run_manager --check "$saved" || fail 'Verification failed. Previous access kept.'
    keep=$(public_blob "$KEY" || true)
    if [ -z "$old" ] || [ -z "$keep" ]; then say 'No verified pair .pub. Automatic revocation skipped.'; return 0; fi
    if confirm 'Revoke the previous public key on the server?'; then
        take_lock; load_profile "$saved"
        [ "$(public_blob "$KEY")" = "$keep" ] || fail 'Profile changed.'
        revoke_native "$old" "$keep" "$fp"
        run_manager --check "$saved" || fail 'Login unverified. Check the remote backup.'
    fi
}
delete_native() {
    local alias_rm=0 forget=0 revoke=0 erase=0 other target matches fp kh="$SD/known_hosts"
    start_change; load_profile "$1"
    say "Remove profile $PROFILE"
    other=$(refs_native "$KEY" | grep -Fxv "$PROFILE" || true)
    say "Local identity file: $KEY"
    fp=$(key_fingerprint_file "$KEY" 2>/dev/null || true)
    say "Key fingerprint: ${fp:-unavailable}"
    if [ -n "$other" ]; then
        printf 'Other profiles referencing the same file or fingerprint (%s):\n' "$(awk 'END{print NR}' <<< "$other")"
        printf '%s\n' "$other" | sed 's/^/  /'
        say 'These are local settings. Remote access has not been tested.'
    else
        say 'No other local profiles reference this key.'
    fi
    say 'known_hosts stores server identities. Removing an entry does not revoke your login key.' 
    if [ -n "$ALIAS" ] && confirm "Remove block Host $ALIAS?"; then alias_rm=1; stage_alias_remove "$ALIAS"; fi
    if confirm "Forget the server host key for $(hostkey_target) in known_hosts?"; then forget=1; fi
    if confirm 'Revoke the public key on the server?'; then revoke=1; fi
    if confirm 'Permanently delete the local key pair?'; then
        [[ -z "$other" && ! -L "$KEY" && -O "$KEY" && -O "$KEY.pub" && "${KEY%/*}" = "$SD" && "${KEY##*/}" != id_* ]] || fail 'Shared or default key, or nonstandard location.'
        if [ -f "$AFTER/cfg" ] && { grep -Fq -- "${KEY##*/}" "$AFTER/cfg" || grep -Eiq '^[[:space:]]*include[ =]' "$AFTER/cfg"; }; then fail 'Check other key references in config.'; fi
        head -c 100 "$KEY" | grep -q 'PRIVATE KEY-----' || fail 'Not a private key.'
        fp=$(public_blob "$KEY") || fail 'Key pair unverified.'
        erase=1
    fi
    stage_row "$PROFILE" yes; stage_meta "$PROFILE" ""
    show_changes "$BEFORE" "$AFTER"
    confirm 'Delete profile and apply the selected actions?' || return 0
    if [ "$revoke" = 1 ]; then revoke_native "$(public_blob "$KEY")" "" "$(key_fingerprint_file "$KEY")"; fi
    if [ "$forget" = 1 ]; then
        target=$(hostkey_target)
        [[ -f "$kh" && ! -L "$kh" ]] || fail 'Check file known_hosts.'
        matches=$(ssh-keygen -F "$target" -f "$kh") || fail 'Entry missing.'
        awk -v t="$target" '!/^#/ && $1!=t && $1!~/^\|1\|/{exit 1}' <<< "$matches" || fail 'Shared or special entry.'
        if confirm "Forget host keys for $target?"; then make_backup "$kh"; ssh-keygen -R "$target" -f "$kh"; fi
    fi
    commit_files
    event_log Delete "$PROFILE"
    if [ "$erase" = 1 ]; then
        prompt "To delete the pair, type $KEY"
        if [ "$REPLY" = "$KEY" ] && [ "$(public_blob "$KEY")" = "$fp" ]; then rm -f "$KEY" "$KEY.pub"; event_log 'Delete key pair' "$PROFILE"; fi
    fi
}
stage_alias_remove() { local ALIAS=""; stage_alias "$1"; }
history_native() {
    local q="" key="${1:-}"
    if [ -t 0 ]; then prompt 'Filter by date, action, result or server'; q="$REPLY"; fi
    local current="$EVENTS"
    [ -f "$current" ] || current=/dev/null
    Q="$q" ID="$key" awk -F '\t' '(ENVIRON["ID"]==""||$3==ENVIRON["ID"]) && (ENVIRON["Q"]==""||index(tolower($0),tolower(ENVIRON["Q"]))){a[++i]=$0}
        END{for(;i>0;i--)print a[i]}' "$current"
}
backups_native() {
    local choice SRC="" list=() n p i selected old oldalias="" data x d g t fav folder
    ui_choose 'BACKUP AND RESTORE' 'Create backup' 'Compare with current settings' 'Restore all settings' 'Restore one profile' 'Roll back the last change' 'Set retention limit' || return 0
    choice="$REPLY"

    case "$choice" in
        6) prompt 'Backups to keep (1–200)' 10; [[ "$REPLY" =~ ^[1-9][0-9]{0,2}$ ]] && [ "$REPLY" -le 200 ] || usage_error 'Invalid limit'; echo "$REPLY" > "$BASE/keep"; return ;;
        [1-5]) ;;
        *) return 0 ;;
    esac
    start_change
    if [ "$choice" = 1 ]; then snapshot "$BEFORE"; event_log 'Create backup' ""; return; fi
    while IFS= read -r p; do
        [[ "$p" =~ ^[0-9]{8}-[0-9]{6}-[0-9]+-[0-9]+$ && -d "$ARCH/$p" ]] || continue
        list[${#list[@]}]="$ARCH/$p"
        if [ "$choice" = 5 ] && ! cmp -s "$ARCH/$p/sums" "$BEFORE/sums"; then SRC="$ARCH/$p"; break; fi
    done < <(ls -1t "$ARCH")
    if [ "$choice" = 5 ]; then
        [ -n "$SRC" ] || fail 'No earlier state for 4.x.'
    else
        [ "${#list[@]}" -gt 0 ] || fail 'No backups'
        local labels=()
        for ((i=0;i<${#list[@]};i++)); do labels[i]="${list[i]##*/}"; done
        while :; do
            ui_choose 'SELECT BACKUP' "${labels[@]}" || return 0
            n="$REPLY"
            SRC="${list[n-1]}"
            [ "$choice" = 4 ] || break
            valid_copy "$SRC" || store_error 'Corrupted backup'
            [ -s "$SRC/reg" ] || fail 'No profiles in this backup.'
            local profiles=() line
            while IFS= read -r line; do profiles[${#profiles[@]}]="$line"; done < <(awk -F '\t' '{print $3 "@" $1 ":" $2,$5}' "$SRC/reg")
            if SKM_UI_CHILD=0 ui_choose 'RESTORE PROFILE' "${profiles[@]}"; then selected="$REPLY"; break; fi
            [ -t 0 ] && [ -t 1 ] || return 0
        done
    fi
    valid_copy "$SRC" || store_error 'Corrupted backup'
    if [ "$choice" = 4 ]; then
        data=$(combined_rows "$SRC/reg" "$SRC/meta" | awk -v i="$selected" 'NR==i{gsub(/\t/,"\034");print}')
        [ -n "$data" ] || fail 'Profile not found'
        IFS=$'\034' read -r HOST PORT USERNAME KEY ALIAS d g t fav <<< "$data"
        validate_record; PROFILE="$USERNAME@$HOST:$PORT"
        if [ -f "$BEFORE/reg" ]; then oldalias=$(ID="$PROFILE" awk -F '\t' '($3 "@" $1 ":" $2)==ENVIRON["ID"]{print $5}' "$BEFORE/reg"); fi
        if [ -n "$ALIAS$oldalias" ]; then stage_alias "${oldalias:-@}"; fi
        stage_row "$PROFILE" no
        stage_meta "$PROFILE" "$PROFILE" "$d" "$g" "$t" "$fav"
    else
        for n in cfg reg meta; do restore_one "$SRC/$n" "$AFTER/$n"; done
    fi
    show_changes "$BEFORE" "$AFTER"
    if [ "$choice" != 2 ] && confirm 'Restore local settings only?'; then commit_files; event_log Restore "${SRC##*/}"; fi
}

self_test() (
    local sandbox script="${BASH_SOURCE[0]}" rc=0
    sandbox=$(mktemp -d "${TMPDIR:-/tmp}/skm-test.XXXXXXXX") || exit 5
    trap 'rm -rf "$sandbox"' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    export HOME="$sandbox" TMPDIR="$sandbox"
    unset SSH_AUTH_SOCK SSH_AGENT_PID
    SD="$HOME/.ssh"; BASE="$SD/ssh-key-manager"; ARCH="$BASE/archives-v4"
    EVENTS="$BASE/events.tsv"; META="$BASE/profiles.tsv"; LOCK="$SD/.ssh-key-setup.lock"
    PENDING="$BASE/pending-v4"; REGISTRY="$SD/ssh-key-setup-registry.tsv"
    local WORK="$BASE/job.test" OWN_LOCK=0 TOKEN=test REPLY="" BEFORE AFTER
    init_store
    mkdir "$WORK" "$HOME/bin"
    export PATH="$HOME/bin:$PATH"
    "$BASH" "$script" --help >/dev/null
    "$BASH" "$script" --unknown >/dev/null 2>&1 || rc=$?
    [ "$rc" = 2 ]
    say 'OK • arguments and exit code'
    mkdir "$LOCK"
    printf '%s\t%s\n' "$$" "$(hostname)" > "$LOCK/owner.tsv"
    rc=0
    (take_lock) 2>/dev/null || rc=$?
    [ "$rc" = 4 ]
    printf '99999999\t%s\n' "$(hostname)" > "$LOCK/owner.tsv"
    start_change
    say 'OK • active and stale locks'
    local HOST=192.0.2.1 USERNAME=alice PORT=22 ALIAS=demo KEY="$SD/test" CONFIG="$SD/config"
    save_native add yes "$HOST" "$PORT" "$USERNAME" "$KEY" "$ALIAS" >/dev/null
    grep -q demo "$REGISTRY"
    grep -q demo "$CONFIG"
    say 'OK • profile and alias save'
    mkdir "$PENDING"
    capture "$PENDING/before"
    printf '# test\n' >> "$CONFIG"
    capture "$PENDING/after"
    rollback_files
    cmp "$CONFIG" "$AFTER/cfg"
    say 'OK • recovery after interrupted write'
    for fmt in json csv tsv; do
        export_profiles "$HOME/file.$fmt" </dev/null >/dev/null
        [ -s "$HOME/file.$fmt" ]
    done
    json_rows "$HOME/file.json" > "$WORK/data"
    grep -q demo "$WORK/data"
    printf '%s\n' '[{"host":"demo","port":22,"user":"u","key":"/test","tags":"\uD83D\uDE80"}]' > "$WORK/unicode"
    json_rows "$WORK/unicode" > "$WORK/result"
    grep -q '🚀' "$WORK/result"
    printf '%s\n' '[{"host":"demo","port":22,"user":"u","key":"/test","host":"other"}]' > "$WORK/invalid"
    if json_rows "$WORK/invalid" 2>/dev/null; then exit 1; fi
    say "OK • JSON, CSV and TSV without Python. Bash $BASH_VERSION"
    local first
    dedicated_path >/dev/null
    first="$KEY"
    mkdir "$SD/keys"
    : > "$first.pub"
    dedicated_path >/dev/null
    [ "$KEY" != "$first" ]
    ssh-keygen -q -t rsa -b 3072 -N "" -f "$SD/test"
    cp "$SD/test" "$SD/copy"
    printf '192.0.2.2\t22\tbob\t%s\t\n192.0.2.3\t22\tcarol\t%s\t\n' "$SD/copy" "$SD/missing" >> "$REGISTRY"
    "$BASH" "$script" --key-audit > "$WORK/audit"
    grep -Fq 'Unique fingerprints: 1 | Shared profiles: 2 | Single: 0 | Unknown: 1' "$WORK/audit"
    say 'OK • dedicated path collision, copied key and missing identity' 
)

SD="$HOME/.ssh"
BASE="$SD/ssh-key-manager"
ARCH="$BASE/archives-v4"
EVENTS="$BASE/events.tsv"
META="$BASE/profiles.tsv"
LOCK="$SD/.ssh-key-setup.lock"
PENDING="$BASE/pending-v4"

native_admin() (
    local op="$1" WORK="" TOKEN="$$-$RANDOM-$RANDOM" OWN_LOCK=0 JOBS_ACTIVE="" BEFORE="" AFTER="" REPLY=""
    local HOST PORT USERNAME KEY ALIAS PROFILE CONFIG="$SD/config" PROBE_FP=() rc=0 mode=""
    shift
    case "$op" in
        --session) ;;
        --dashboard) [ "$#" -le 3 ] || usage_error "$op [mode] [workers] [timeout]" ;;
        --find|--history) [ "$#" -le 1 ] || usage_error "$op [filter]" ;;
        --keys|--recover|--backups|--exchange) [ "$#" = 0 ] || usage_error "Extra arguments $op" ;;
        *) [ "$#" = 1 ] && [ -n "$1" ] || usage_error "Specify an argument for $op" ;;
    esac
    init_store
    WORK=$(mktemp -d "$BASE/job.XXXXXXXX") || exit 5
    trap 'native_cleanup' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    if [ -e "$PENDING" ]; then take_lock; fi
    case "$op" in
        --session|--edit|--duplicate|--delete|--backups|--import) take_lock ;;
    esac
    case "$op" in
        --recover) ;;
        --session) start_change; run_change "$@" ;;
        --find) find_native "${1:-}" ;;
        --edit|--duplicate) edit_native "$op" "$1" ;;
        --keys) keys_native ;;
        --backups) backups_native ;;
        --history) history_native "${1:-}" ;;
        --dashboard) dashboard_native "$@" ;;
        --report) report_native "$1" ;;
        --rotate) rotate_native "$1" ;;
        --delete) delete_native "$1" ;;
        --connect)
            load_profile "$1"
            profile_ssh || rc=$?
            event_log SSH "$PROFILE" "$rc"
            [ "$rc" = 0 ] || exit 1 ;;
        --import|--export|--exchange)
            if [ "$op" = --exchange ]; then
                ui_choose 'IMPORT AND EXPORT' 'Import from SSH config' 'Import from file' 'Export profiles' || exit 0
                mode="$REPLY"
                case "$mode" in
                    1) op=--import; REPLY="$SD/config" ;;
                    2|3) prompt 'CSV, TSV or JSON file path'
                         if [ "$mode" = 2 ]; then op=--import; else op=--export; fi ;;
                    *) exit 0 ;;
                esac
            else REPLY="$1"; fi
            absolute_path "$REPLY"; local filename="$REPLY"
            if [ "$op" = --export ]; then export_profiles "$filename"
            else
                import_profiles "$filename"
            fi ;;
        *) usage_error "Unknown action $op" ;;
    esac
)
admin() {
    case "$1" in
        --save) shift; save_native "$@" ;;
        --event) shift; init_store; event_log "$@" ;;
        --self-test) self_test ;;
        *) native_admin "$@" ;;
    esac
}

log_profile_exit() {
    local rc="$1" outcome="OK"
    if [ -n "$CLI_TARGET" ] && [ "${SELECTED_INDEX:--1}" -ge 0 ]; then
        [ "$rc" = 0 ] || outcome="Error $rc"
        admin --event "$CLI_MODE" "${REG_USERS[SELECTED_INDEX]}@${REG_HOSTS[SELECTED_INDEX]}:${REG_PORTS[SELECTED_INDEX]}" "$outcome" || true
    fi
}
main() {
    local DEDICATED=0 CLI_MODE=tui CLI_TARGET="" CLI_HOST="" CLI_USER="" CLI_PORT="" CLI_KEY="" CLI_ALIAS="" CLI_LOGIN_KEY=""
    local MENU_PICK=0 STATUS="" SELECTED_INDEX=-1
    local REG_HOSTS=() REG_PORTS=() REG_USERS=() REG_KEYS=() REG_ALIASES=()
    local IDS=() FPS=() GROUPS_BY_KEY=() COUNTS=() SHARED UNIQUE UNKNOWN
    case "${1:-}" in
        --key-audit|--migrate-keys)
            [ "$#" = 1 ] || usage_error "Unexpected arguments for $1"
            command -v ssh-keygen >/dev/null || return 6
            if [ "$1" = --key-audit ]; then audit_keys; else migrate_keys; fi
            return ;;
        --self-test|--find|--connect|--edit|--duplicate|--rotate|--delete|--dashboard|--report|--keys|--backups|--import|--export|--history|--exchange)
            [ "$1" = --self-test ] || check_local_requirements "${1#--}" || return 6
            admin "$@"; return ;;
    esac
    if ! [[ "${SKM_TIMEOUT:-10}" =~ ^([1-9]|[1-5][0-9]|60)$ ]]; then SKM_TIMEOUT=10; fi
    parse_args "$@"
    if [ "$DEDICATED" = 1 ]; then
        [[ -z "$CLI_KEY" && ( "$CLI_MODE" = add || "$CLI_MODE" = dry-run || "$CLI_MODE" = new-key ) ]] || usage_error 'Use --dedicated with --add, --dry-run or --new-key and omit --key.'
    fi
    if [ -e "$PENDING" ]; then
        case "$CLI_MODE" in
            help|dry-run) ;;
            *) admin --recover ;;
        esac
    fi
    if [[ "$CLI_MODE" = check || "$CLI_MODE" = diagnose || "$CLI_MODE" = audit ]]; then
        trap 'exit 130' INT
        trap 'exit 143' TERM
    fi
    [ "$CLI_MODE" = help ] || check_local_requirements "$CLI_MODE" || return "$RC_DEP"
    if [[ "$CLI_MODE" = check && -z "$CLI_TARGET" ]]; then admin --dashboard full; return; fi
    case "$CLI_MODE" in
        tui) ui_main ;;
        help) show_help ;;
        list) show_registry ;;
        add|new-key) admin --session "$@" ;;
        check|diagnose|audit)
            local rc=0
            case "$CLI_MODE" in
                check) check_profiles "$CLI_TARGET" || rc=$? ;;
                diagnose) diagnose_profile "$CLI_TARGET" || rc=$? ;;
                audit) audit_profile "$CLI_TARGET" || rc=$? ;;
            esac
            case "$rc" in 0|130|143) ;; *) rc=1 ;; esac
            log_profile_exit "$rc"
            return "$rc" ;;
        remove) [ -t 0 ] || usage_error 'Removal requires a terminal.'
                admin --session "$@" ;;
        dry-run) (preview_add) ;;
    esac
}

if [[ "${BASH_SOURCE[0]}" = "$0" ]]; then
    trap 'exit 130' INT
    trap 'exit 143' TERM
    main "$@"
fi
