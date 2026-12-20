#!/usr/bin/env bash
# Installs the unit and binary, proves the beacon came back, publishes its address and identity.
set -euo pipefail

unit=mahbot-beacon
directory=/opt/mahbot-beacon
binary=$directory/bin/mahbot-beacon-server
previous=$directory/bin/mahbot-beacon-server.previous
saved=$directory/bin/mahbot-beacon-server.rollback
installed=/etc/systemd/system/$unit.service
staged_unit=$directory/mahbot-beacon.service
previous_unit=$directory/mahbot-beacon.service.previous
# The document the site serves; its directory is the admin's and is never created here.
document_directory=/var/lib/mahbot-peers
document=$document_directory/beacon.json
document_source=$directory/beacon.json.source

unit_file=
shipped=
rollback=no
accept_new_identity=no
unit_changed=no
identity=
published=
document_unchanged=no
failure=
no_position="no journal position could be read"

say() { printf '%s\n' "$*" || true; }
# A message that cannot be written must not change what the deploy does.
warn() { printf 'beacon-deploy: %s\n' "$*" >&2 || true; }
die() {
  warn "$*"
  exit 1
}

usage() {
  cat <<'EOF'
usage: beacon-deploy.sh --unit-file PATH --binary PATH [--accept-new-identity]
       beacon-deploy.sh --rollback
EOF
}

# The document publishes this address, so it must be a dialable literal IPv4 and port, not 0.0.0.0.
judge_listen() { # $1 = the --listen argument
  local octet='(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])' ip=${1%:*} port=${1##*:}
  [[ $ip =~ ^$octet(\.$octet){3}$ ]] ||
    die "--listen $1 is not a literal IPv4 address: the document publishes it, and a client cannot dial anything else"
  [ "$ip" != 0.0.0.0 ] ||
    die "--listen $1 binds the wildcard: the document publishes the address clients dial, not 0.0.0.0"
  [[ $port =~ ^[0-9]{1,5}$ ]] && [ "$((10#$port))" -ge 1 ] && [ "$((10#$port))" -le 65535 ] ||
    die "--listen $1 names no port: the document publishes an address and a port"
}

while [ $# -gt 0 ]; do
  case $1 in
    --binary)
      [ $# -ge 2 ] || die "--binary needs a path"
      shipped=$2
      shift 2
      ;;
    --unit-file)
      [ $# -ge 2 ] || die "--unit-file needs a path"
      unit_file=$2
      shift 2
      ;;
    --rollback) rollback=yes; shift ;;
    --accept-new-identity) accept_new_identity=yes; shift ;;
    -h | --help) usage; exit 0 ;;
    *)
      warn "unknown argument: $1"
      usage >&2
      exit 2
      ;;
  esac
done

if [ "$rollback" = yes ]; then
  [ "$accept_new_identity" = no ] ||
    die "--accept-new-identity cannot be combined with --rollback: a rollback never accepts a new identity"
  [ -z "$shipped$unit_file" ] || die "--rollback takes no --binary or --unit-file"
else
  [ -n "$shipped" ] || {
    usage >&2
    die "--binary is required"
  }
  [ -n "$unit_file" ] || {
    usage >&2
    die "--unit-file is required"
  }
  [ -f "$shipped" ] || die "$shipped is not a file"
  [ -f "$unit_file" ] || die "$unit_file is not there"
  resolved=$(readlink -f "$shipped") || die "$shipped could not be resolved to a path"
  shipped=$resolved
fi

[ "$(id -u)" -ne 0 ] ||
  die "run this as the deploy account, not as root: the files must belong to the account the next deploy runs as"
[ -d "$directory/bin" ] ||
  die "$directory/bin is not there: the admin creates it before the first deploy"
[ -w "$directory" ] ||
  die "$directory is not writable by this account: the admin creates it for beacon-deploy, the account the deploy runs as"
[ -w "$directory/bin" ] ||
  die "$directory/bin is not writable by this account: the admin creates it for beacon-deploy, the account the deploy runs as"
if [ "$rollback" = no ]; then
  [ -d "$document_directory" ] ||
    die "$document_directory is not there: the admin creates it for beacon-deploy, mode 0755, before the first deploy"
  [ -w "$document_directory" ] ||
    die "$document_directory is not writable by this account: the admin creates it for beacon-deploy, the account the deploy runs as"
  [ -x "$document_directory" ] ||
    die "$document_directory is not searchable by this account: the admin creates it for beacon-deploy, mode 0755"
  resolved=$(readlink -f "$document_directory") ||
    die "$document_directory could not be resolved to a path"
  document_directory=$resolved
  document=$document_directory/beacon.json
  mode=$(stat -c '%a' "$document_directory") ||
    die "the mode of $document_directory could not be read"
  [ $((8#$mode & 8#022)) -eq 0 ] ||
    die "$document_directory is mode $mode: group and others must not be able to write it, or the document could be replaced"
  [ $((8#$mode & 8#005)) -eq $((8#005)) ] ||
    die "$document_directory is mode $mode: others must be able to read and search it, so the site can serve $document"
fi
# Every command the run needs is asked of `sudo -n -l` before anything is touched.
for command in \
  "/usr/bin/install -m 0644 -o root -g root $staged_unit $installed.new" \
  "/usr/bin/mv -f $installed.new $installed" \
  "/usr/bin/rm -f $installed" \
  "/usr/bin/systemctl daemon-reload" \
  "/usr/bin/systemctl reset-failed $unit" \
  "/usr/bin/systemctl restart $unit" \
  "/usr/bin/systemctl stop $unit"; do
  # shellcheck disable=SC2086 # the words are the command line sudo is asked about
  sudo -n -l $command >/dev/null 2>&1 ||
    die "the deploy account cannot run this without a password: $command"
done
id -nG | tr ' ' '\n' | grep -qx systemd-journal ||
  die "the deploy account is not in the systemd-journal group: the admin adds it, and it is what lets the deploy read the unit's log"
# Nothing is installed before the host can start the unit it would run.
source_unit=${unit_file:-$installed}
[ -f "$source_unit" ] || die "no unit at $source_unit"
user=$(awk -F= '/^User=/{print $2; exit}' "$source_unit") ||
  die "$source_unit could not be read for its User= account"
[ -n "$user" ] || die "$source_unit names no User= account"
listen=$(awk '/^ExecStart=/{for (i = 1; i <= NF; i++) if ($i == "--listen") { print $(i + 1); exit }}' "$source_unit") ||
  die "$source_unit could not be read for its --listen address"
[ -n "$listen" ] || die "$source_unit names no --listen address"
[ "$rollback" = yes ] || judge_listen "$listen"
port=${listen##*:}
root=$(awk '/^ExecStart=/{for (i = 1; i <= NF; i++) if ($i == "--root") { print $(i + 1); exit }}' "$source_unit") ||
  die "$source_unit could not be read for its --root directory"
[ -n "$root" ] || die "$source_unit names no --root directory"
id -u "$user" >/dev/null 2>&1 ||
  die "the service account $user does not exist: the admin creates it before the first deploy"
[ -d "$root" ] ||
  die "the key root $root does not exist: the admin creates it, owned by $user, mode 0700"
resolved=$(readlink -f "$root") || die "the key root $root could not be resolved to a path"
root=$resolved
owner=$(stat -c '%U' "$root") || die "the owner of $root could not be read"
[ "$owner" = "$user" ] ||
  die "the key root $root belongs to $owner, not $user: the admin fixes its owner before a deploy"

# The library's directory rule as far as a mode carries it; a sticky holder is the one allowance.
judge_directory() { # $1 = path, $2 = "holder" for the sticky allowance
  local mode
  mode=$(stat -c '%a' "$1") || die "the mode of $1 could not be read"
  if [ "${2:-}" = holder ] && [ $((8#$mode & 8#1000)) -ne 0 ]; then
    :
  elif [ $((8#$mode & 8#022)) -ne 0 ]; then
    die "$1 is mode $mode: group and others must not be able to write it"
  fi
  [ $((8#$mode & 8#500)) -eq $((8#500)) ] ||
    die "$1 is mode $mode: its owner must be able to read and search it"
}

judge_directory "$root"
judge_directory "$(dirname "$root")" holder

entries_after() { # $1 = cursor to read after, empty for all of them
  local args=(-q --no-pager -o cat -u "$unit")
  [ -z "${1:-}" ] || args+=(--after-cursor="$1")
  journalctl "${args[@]}" 2>/dev/null
}

# Judged after this position: from the journal's start, the previous start's lines would prove it.
position() {
  local mark lines
  mark=$(journalctl -q --no-pager -o cat -n 0 --show-cursor -u "$unit" 2>/dev/null |
    sed -n 's/^-- cursor: //p') || return 1
  if [ -z "$mark" ]; then
    lines=$(entries_after '') || return 1
    [ -z "$lines" ] || return 1
  fi
  printf '%s' "$mark"
}

# A complete file, then one rename: no destination path ever names a half-written file.
publish() { # $1 = source, $2 = destination, $3 = mode
  if install -m "$3" "$1" "$2.next" && mv -f "$2.next" "$2"; then
    return 0
  fi
  rm -f "$2.next"
  return 1
}

# A failed step leaves the fact it observed in $failure, not a claim about the step before it.
install_unit() { # $1 = source
  failure="$1 could not be copied to $staged_unit"
  publish "$1" "$staged_unit" 0644 || return 1
  failure="$staged_unit could not be written as $installed.new"
  sudo -n install -m 0644 -o root -g root "$staged_unit" "$installed.new" || return 1
  failure="$installed.new could not be renamed to $installed"
  sudo -n mv -f "$installed.new" "$installed" || return 1
  failure="$installed was installed and systemd did not reload it"
  sudo -n systemctl daemon-reload
}

# Only a unit this run installed is put back: an older one is not the same generation.
restore_unit() {
  [ "$unit_changed" = yes ] || return 0
  if [ -f "$previous_unit" ]; then
    warn "putting the previous unit back"
    install_unit "$previous_unit" || die "the previous unit could not be put back: $failure"
  else
    warn "removing the unit this run installed"
    sudo -n rm -f "$installed" || die "$installed could not be removed"
    sudo -n systemctl daemon-reload || warn "$installed was removed and systemd did not reload it"
    rm -f "$staged_unit" || die "$staged_unit could not be removed"
  fi
}

abandon_unit() { # $1 = the fact that was observed
  warn "$1"
  restore_unit
  warn "the beacon was not restarted"
  exit 1
}

install_unit_if_changed() {
  local state
  cmp -s "$unit_file" "$installed" 2>/dev/null && return 0
  say "installing $unit_file as $installed"
  if [ -f "$installed" ]; then
    publish "$installed" "$previous_unit" 0644 ||
      die "the installed unit could not be copied to $previous_unit"
  else
    rm -f "$previous_unit" || die "$previous_unit could not be removed"
  fi
  unit_changed=yes
  install_unit "$unit_file" || abandon_unit "$failure"
  state=$(systemctl show -p LoadState --value "$unit") ||
    abandon_unit "systemd could not say whether $unit loads"
  [ "$state" = loaded ] || abandon_unit "$unit does not load ($state)"
}

# A beacon up without its key root is a different beacon and breaks every pin. With the deliberate
# statement it must instead come up on a new, well-formed identity; without one it must keep the
# published identity.
wait_ready() { # $1 = journal position, $2 = expected identity (empty on first start), $3 = expected address (empty to skip)
  local i=0 log fp bound
  while [ "$i" -lt 40 ]; do
    i=$((i + 1))
    sleep 0.5
    systemctl is-active --quiet "$unit" || continue
    log=$(entries_after "$1") || continue
    case $log in
      *"listening on "*) ;;
      *) continue ;;
    esac
    bound=$(printf '%s\n' "$log" | sed -n 's/^listening on //p' | tail -n 1)
    if [ -n "${3:-}" ] && [ "$bound" != "$3" ]; then
      warn "the beacon is listening on $bound, and the unit starts it on $3"
      return 1
    fi
    fp=$(printf '%s\n' "$log" | sed -n 's/^identity //p' | tail -n 1)
    [ -n "$fp" ] || continue
    if [ -n "$2" ]; then
      if [ "$fp" != "$2" ]; then
        warn "the beacon came up as $fp, and the published identity is $2"
        return 1
      fi
    elif [ "$accept_new_identity" = yes ]; then
      [[ $fp =~ ^[0-9a-f]{64}$ ]] ||
        {
          warn "the beacon came up as $fp, which is not sixty-four lowercase hexadecimal characters"
          return 1
        }
    fi
    say "the beacon is up on UDP $port: identity $fp"
    identity=$fp
    return 0
  done
  warn "the beacon did not prove it came back after the restart"
  entries_after "$1" >&2 || warn "the journal of $unit could not be read"
  systemctl status "$unit" --no-pager --lines=0 >&2 || true
  return 1
}

# Written only after the verified start, as the deploy account, into the admin's directory.
publish_document() {
  if [[ ! $identity =~ ^[0-9a-f]{64}$ ]]; then
    warn "the beacon's identity $identity is not sixty-four lowercase hexadecimal characters: the beacon is up on the verified binary, and $document was not written"
    return 1
  fi
  document_unchanged=no
  expected_line=$(printf '{"address":"%s","fingerprint":"%s"}' "$listen" "$identity")
  if [ -f "$document" ] && [ "$(cat "$document")" = "$expected_line" ]; then
    document_unchanged=yes
  fi
  if ! printf '{"address":"%s","fingerprint":"%s"}\n' "$listen" "$identity" > "$document_source"; then
    rm -f "$document_source"
    warn "$document_source could not be prepared: the beacon is up on the verified binary, and $document was not written"
    return 1
  fi
  if ! publish "$document_source" "$document" 0644; then
    rm -f "$document_source"
    warn "$document could not be written: it is unchanged, and the beacon is up on the verified binary"
    return 1
  fi
  rm -f "$document_source" || warn "$document_source could not be removed"
  say "published $document"
}

# `reset-failed` first: a unit in `start-limit-hit` refuses to start until that state is cleared.
restart_and_verify() { # $1 = journal position, $2 = expected identity, $3 = expected address (empty to skip)
  sudo -n systemctl reset-failed "$unit" || true
  sudo -n systemctl restart "$unit" ||
    {
      warn "the unit $unit could not be restarted"
      return 1
    }
  wait_ready "$1" "$2" "${3:-}"
}

# The one rollback: `--rollback` and an unverified deploy both end here, so it exists once. A
# previous binary that cannot read the current key file cannot prove the identity; it is not left
# installed, and the installed binary stays for a deliberate deploy.
roll_back() { # $1 = the identity to come back as, empty when no document is published
  local start
  sudo -n systemctl stop "$unit" ||
    die "the unit could not be stopped before the rollback: the beacon may still be running, and a person is needed"
  restore_unit
  publish "$binary" "$saved" 0755 ||
    die "the running binary could not be copied to $saved: the beacon is stopped and needs a person"
  publish "$previous" "$binary" 0755 ||
    {
      rm -f "$saved"
      die "the previous binary could not be put back: the beacon is stopped and needs a person"
    }
  start=$(position) || give_up "$no_position, so the previous binary could not be verified"
  restart_and_verify "$start" "$1" "" ||
    give_up "the previous binary did not prove it came back either"
  rm -f "$previous" || die "$previous could not be removed"
  rm -f "$saved" || die "$saved could not be removed"
  return 0
}

give_up() { # $1 = why
  if [ -f "$saved" ]; then
    if publish "$saved" "$binary" 0755; then
      rm -f "$saved" || warn "$saved could not be removed"
    else
      warn "the installed binary could not be put back; it is kept at $saved"
    fi
  fi
  sudo -n systemctl stop "$unit" ||
    die "$1, and the unit could not be stopped: a person is needed"
  warn "the previous binary cannot read the current key file, or did not come up"
  if [ -f "$saved" ]; then
    warn "the previous binary is left at $binary and the key-reading binary is kept at $saved; the unit is stopped"
  else
    warn "the previous binary is not left installed; the installed binary stays at $binary and the unit is stopped"
  fi
  warn "a deliberate deploy with --accept-new-identity is the way forward (delete identity.key first if the current key file cannot be read)"
  die "$1: the beacon is stopped and needs a person"
}

# The published document names the identity clients pin, so it is the baseline an ordinary deploy
# protects. An absent document is a first deploy, not a change to accept.
read_published() {
  [ -f "$document" ] || return 0
  published=$(sed -n 's/.*"fingerprint":"\([0-9a-f]\{64\}\)".*/\1/p' "$document" | head -n 1) ||
    die "$document could not be read for its fingerprint"
  [ -n "$published" ] ||
    die "$document names no fingerprint: a deploy cannot tell whether the identity it disturbs is the published one"
}

if [ "$rollback" = no ] && ! entries_after '' >/dev/null; then
  die "the journal of $unit could not be read for its identity line"
fi

read_published
if [ "$rollback" = yes ]; then
  [ -x "$previous" ] || die "no previous binary at $previous"
  roll_back "$published"
  [ -n "$published" ] ||
    say "no published document exists: this rollback proves the beacon answers, not that it kept its identity"
  say "rolled back: the target is spent, and the next deploy sets a new one"
  exit 0
fi

if [ -z "$published" ] && [ -e "$binary" ] && [ "$accept_new_identity" = no ]; then
  die "$document is missing while $binary is installed, so this deploy cannot prove the identity survives it: restore the published document, or run a deliberate deploy with --accept-new-identity"
fi

# It must run here, before the beacon is disturbed: a binary for another libc fails at this line.
"$shipped" --help >/dev/null 2>&1 ||
  die "$shipped does not run on this host"

start=$(position) || die "$no_position, so the beacon could not be verified"

install_unit_if_changed

[ ! -e "$binary" ] || publish "$binary" "$previous" 0755 ||
  abandon_unit "the running binary could not be copied to $previous"
publish "$shipped" "$binary" 0755 || abandon_unit "the new binary could not be put in place"

expected=
if [ -n "$published" ] && [ "$accept_new_identity" = no ]; then
  expected=$published
fi

if restart_and_verify "$start" "$expected" "$listen"; then
  if publish_document; then
    rm -f "$saved" || warn "$saved could not be removed"
    [ -n "$published" ] ||
      say "this is the beacon's first start: $document now holds the address and the identity clients pin"
    if [ -n "$published" ] && [ "$identity" != "$published" ]; then
      say "the identity changed from $published to $identity, as accepted"
    fi
    exit 0
  fi
  if [ "$document_unchanged" = yes ]; then
    die "$document could not be written: it already names this address and identity, and the beacon is up on it"
  fi
  # The beacon must never run on an identity the published document does not name.
  sudo -n systemctl stop "$unit" ||
    die "$document could not be written and the unit could not be stopped: a person is needed"
  restore_unit
  die "$document could not be written: the document is unchanged, and the beacon is stopped"
fi

warn "the restart was not verified"
if [ "$accept_new_identity" = yes ]; then
  sudo -n systemctl stop "$unit" ||
    die "the unit could not be stopped: a person is needed"
  restore_unit
  warn "a deliberate deploy does not roll back: the document is unchanged, the unit is stopped, and the installed binary stays at $binary"
  warn "if the new binary could not read the current key file, delete identity.key inside the key root, then run the deliberate deploy again"
  die "the deliberate deploy failed and the beacon is stopped: a person is needed"
fi
if [ -x "$previous" ]; then
  roll_back "$published"
  die "rolled back to the previous binary: the new one was not verified"
fi

# Nothing to go back to: the binary goes before the unit, and the unit is stopped first.
sudo -n systemctl stop "$unit" ||
  die "the unit could not be stopped: the new binary and the unit are left for a person"
rm -f "$binary" || die "$binary could not be removed"
restore_unit
die "there was no previous binary to go back to: the new binary is removed and the beacon is stopped"
