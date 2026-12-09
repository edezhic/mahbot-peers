#!/usr/bin/env bash
# Installs the beacon's unit and binary, restarts the service, proves the beacon came back, and
# publishes its address and identity for the site — putting back what it replaced when the restart
# did not prove it. README.md, "The beacon's host", says what a deploy does, what a failure leaves
# behind and what the host must already hold.
#
#   bash beacon-deploy.sh --unit-file PATH --binary PATH
#   bash beacon-deploy.sh --rollback
set -euo pipefail

unit=mahbot-beacon
directory=/opt/mahbot-beacon
binary=$directory/bin/mahbot-beacon-server
previous=$directory/bin/mahbot-beacon-server.previous
installed=/etc/systemd/system/$unit.service
staged_unit=$directory/mahbot-beacon.service
previous_unit=$directory/mahbot-beacon.service.previous
# The document the site serves: the beacon's address and identity, written only by a deploy
# that proved the beacon came up. The directory is the admin's and is never created here.
document_directory=/var/lib/mahbot-peers
document=$document_directory/beacon.json
document_source=$directory/beacon.json.source

unit_file=
shipped=
rollback=no
unit_changed=no
# The identity the last verified start printed, set by wait_ready.
identity=
# Set by each step of install_unit, so a failure is named by the fact it observed.
failure=
# With no position to judge a restart after, there is no verification to be made.
no_position="no journal position could be read"

say() { printf '%s\n' "$*" || true; }
# A message that cannot be written must not change what the deploy does: a closed stream is not
# a reason to skip the step the message was about.
warn() { printf 'beacon-deploy: %s\n' "$*" >&2 || true; }
die() {
  warn "$*"
  exit 1
}

usage() {
  cat <<'EOF'
usage: beacon-deploy.sh --unit-file PATH --binary PATH
       beacon-deploy.sh --rollback
EOF
}

# The document publishes the address the unit starts the beacon on, so that argument must be one
# a client can dial: a literal IPv4 address and port, never the wildcard. A rollback skips this:
# it writes no document and must run whatever an older unit was started with.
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
    -h | --help) usage; exit 0 ;;
    *)
      warn "unknown argument: $1"
      usage >&2
      exit 2
      ;;
  esac
done

# The arguments are judged before the host is: a run with none says so, rather than
# reporting whichever precondition the host happens to fail first.
if [ "$rollback" = yes ]; then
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
# The deploy writes in both of these, so both must be the deploy account's.
[ -w "$directory" ] ||
  die "$directory is not writable by this account: the admin creates it for beacon-deploy, the account the deploy runs as"
[ -w "$directory/bin" ] ||
  die "$directory/bin is not writable by this account: the admin creates it for beacon-deploy, the account the deploy runs as"
# A publishing deploy writes the document the site serves; a rollback writes nothing and must run
# even after a person has removed the directory. The directory is the admin's: it is judged here,
# never created, and it must stay readable and searchable by others so the site can serve the file
# — and not writable by them, so the document cannot be replaced.
if [ "$rollback" = no ]; then
  [ -d "$document_directory" ] ||
    die "$document_directory is not there: the admin creates it for beacon-deploy, mode 0755, before the first deploy"
  [ -w "$document_directory" ] ||
    die "$document_directory is not writable by this account: the admin creates it for beacon-deploy, the account the deploy runs as"
  [ -x "$document_directory" ] ||
    die "$document_directory is not searchable by this account: the admin creates it for beacon-deploy, mode 0755"
  # The library resolves a root before judging it, and a link here is likewise somebody's choice
  # of directory rather than a fact about who may write there.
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
# Every command the run will need, asked before anything is touched: an entry the rule lacks is
# named here rather than half-way through a deploy. `sudo -n -l` asks whether this account may
# run the command without a password, so a missing entry and an entry that wants one both stop
# the deploy here.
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
# Everything is judged from the unit that will run: the repository's copy on a deploy, the
# installed one on a rollback. Nothing is installed until the host can start it — a missing
# account or key root is named here rather than left behind as a service that cannot start.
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
# The library resolves a root before judging it, so a link is somebody's choice of
# directory rather than a fact about who may write there.
resolved=$(readlink -f "$root") || die "the key root $root could not be resolved to a path"
root=$resolved
owner=$(stat -c '%U' "$root") || die "the owner of $root could not be read"
[ "$owner" = "$user" ] ||
  die "the key root $root belongs to $owner, not $user: the admin fixes its owner before a deploy"

# The library's directory rule, as far as a mode can carry it: no group or other write, and
# the owner able to read and search. A sticky directory is the holder's one allowance, which
# is what makes /tmp an acceptable parent; it never reaches the root itself.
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
# An account that can create or remove an entry in the holder can replace the root itself.
judge_directory "$(dirname "$root")" holder

# The journal lines the unit wrote after a cursor; an empty cursor reads all of them.
# Only the unit's own lines come back: journalctl's diagnostics are not the beacon's. A read
# that fails returns non-zero, so a caller that has to say why it could not verify can.
entries_after() { # $1 = cursor to read after, empty for all of them
  local args=(-q --no-pager -o cat -u "$unit")
  [ -z "${1:-}" ] || args+=(--after-cursor="$1")
  journalctl "${args[@]}" 2>/dev/null
}

# The journal position a restart is judged after. Empty only for an empty journal: with lines
# behind it, verification from the beginning would be satisfied by the previous start's
# `listening on` and identity before this one has bound anything. Returns non-zero when no
# position can be taken, which is a verification that cannot be made.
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

# A complete file, then one rename: no destination path ever names a half-written file, the
# rollback copies included. A failure takes the half-written one with it, so nothing a later
# publish could mistake for a complete file is left where it fell.
publish() { # $1 = source, $2 = destination, $3 = mode
  if install -m "$3" "$1" "$2.next" && mv -f "$2.next" "$2"; then
    return 0
  fi
  rm -f "$2.next"
  return 1
}

# Installs $1 as the unit and makes systemd read it. A step that fails leaves the fact it
# observed in $failure: a unit that was written and not reloaded is not a unit that could
# not be installed, and the caller's message has to say which.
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

# Only a unit this run installed is put back: an older one kept from a previous deploy is
# not the same generation as the binary being restored. A first deploy has nothing to put
# back, so its unit is removed rather than left for a start that cannot succeed.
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

# A failure after this run installed the unit and before anything restarted the service: the
# unit goes back, and the service is left as it was.
abandon_unit() { # $1 = the fact that was observed
  warn "$1"
  restore_unit
  warn "the beacon was not restarted"
  exit 1
}

# The unit is installed only when it differs, and only after the binary it starts has
# been shown to run here.
install_unit_if_changed() {
  local state
  cmp -s "$unit_file" "$installed" 2>/dev/null && return 0
  say "installing $unit_file as $installed"
  if [ -f "$installed" ]; then
    publish "$installed" "$previous_unit" 0644 ||
      die "the installed unit could not be copied to $previous_unit"
  else
    # A unit kept from an older generation is not this host's unit: with nothing installed
    # there is nothing to put back.
    rm -f "$previous_unit" || die "$previous_unit could not be removed"
  fi
  unit_changed=yes
  install_unit "$unit_file" || abandon_unit "$failure"
  state=$(systemctl show -p LoadState --value "$unit") ||
    abandon_unit "systemd could not say whether $unit loads"
  [ "$state" = loaded ] || abandon_unit "$unit does not load ($state)"
}

# Alive, answering, on the address the unit was started with, and the identity it printed. The
# `listening on` line is the beacon's own word that the socket is there and which address it bound;
# the identity is the one thing a deploy can break without noticing, because a beacon that came up
# without its key root is a different beacon and breaks every pin. Anything less is not a proof
# that the beacon came back, whatever kept it from being one.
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
    if [ -n "$2" ] && [ "$fp" != "$2" ]; then
      warn "the beacon came up as $fp, and the journal last held $2"
      return 1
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

# The document the site serves: the address the unit starts the beacon on and the identity the
# verified start printed. Written only after that proof, as the deploy account, into the
# admin-created directory: a complete file beside the destination, then one rename, so a reader
# never sees a half-written document. A failure leaves the previous document in place and says so.
publish_document() {
  [[ $identity =~ ^[0-9a-f]{64}$ ]] ||
    die "the beacon's identity $identity is not sixty-four lowercase hexadecimal characters: the beacon is up on the verified binary, and $document was not written"
  printf '{"address":"%s","fingerprint":"%s"}\n' "$listen" "$identity" > "$document_source" ||
    {
      rm -f "$document_source"
      die "$document_source could not be prepared: the beacon is up on the verified binary, and $document was not written"
    }
  if ! publish "$document_source" "$document" 0644; then
    rm -f "$document_source"
    die "$document could not be written: it is unchanged, and the beacon is up on the verified binary"
  fi
  rm -f "$document_source" || warn "$document_source could not be removed"
  say "published $document"
}

# A restart from a known state and the proof it came back. `reset-failed` first: a
# binary that refused its key root trips the unit's start limit, and a unit in
# `start-limit-hit` refuses to start until that state is cleared — which is what the
# recovery restart is for.
restart_and_verify() { # $1 = journal position, $2 = expected identity, $3 = expected address (empty to skip)
  sudo -n systemctl reset-failed "$unit" || true
  sudo -n systemctl restart "$unit" ||
    {
      warn "the unit $unit could not be restarted"
      return 1
    }
  wait_ready "$1" "$2" "${3:-}"
}

# The one rollback: the unit this run installed put back, the previous binary in place, a
# restart from a known journal position, and the target spent. `--rollback` and a deploy
# whose new binary was not verified both end here, so the sequence exists once.
roll_back() { # $1 = the identity to come back as, empty when the journal holds none
  local start
  restore_unit
  publish "$previous" "$binary" 0755 || die "the previous binary could not be put back"
  # The journal proves the beacon answered; it is not what the rollback is for. A position it
  # cannot take leaves the binary back and the unit stopped, never a verification from the
  # journal's beginning, where the previous start's lines would prove anything.
  start=$(position) || give_up "$no_position, so the previous binary could not be verified"
  restart_and_verify "$start" "$1" "" ||
    give_up "the previous binary did not prove it came back either"
  rm -f "$previous" || die "$previous could not be removed"
}

give_up() { # $1 = why
  sudo -n systemctl stop "$unit" ||
    die "$1, and the unit could not be stopped: a person is needed"
  die "$1: the beacon is stopped and needs a person"
}

# The identity the journal holds. A deploy that cannot read it cannot prove the identity it is
# about to disturb survives; a person's rollback still runs, and the verification says what it
# could not prove.
if ! before=$(entries_after '' | sed -n 's/^identity //p' | tail -n 1) && [ "$rollback" = no ]; then
  die "the journal of $unit could not be read for its identity line"
fi

if [ "$rollback" = yes ]; then
  [ -x "$previous" ] || die "no previous binary at $previous"
  roll_back "$before"
  # Only a rollback that was verified gets this far, so the beacon did answer. What it answered
  # as is the one thing an identity line that was not read cannot show.
  [ -n "$before" ] ||
    say "no identity line was read from the journal: this rollback proves the beacon answers, not that it kept its identity"
  say "rolled back: the target is spent, and the next deploy sets a new one"
  exit 0
fi

# Empty is a first start — and only a first start. A binary already installed must have left
# its identity in the journal, or this deploy cannot prove the identity it is about to
# disturb survives it, and a restart is what puts the line back.
if [ -z "$before" ] && [ -e "$binary" ]; then
  die "the journal holds no identity line for the binary that is installed, so this deploy cannot prove the identity survives it: restart the unit, which prints one, and deploy again"
fi

# It has to run here, before the running beacon is disturbed: a binary built against
# another libc fails at this line rather than under a restarting unit.
"$shipped" --help >/dev/null 2>&1 ||
  die "$shipped does not run on this host"

start=$(position) || die "$no_position, so the beacon could not be verified"

install_unit_if_changed

# Nothing between here and the restart touches the running service, so a failure puts back
# the unit this run installed and leaves a beacon that is still running what it was running.
[ ! -e "$binary" ] || publish "$binary" "$previous" 0755 ||
  abandon_unit "the running binary could not be copied to $previous"
publish "$shipped" "$binary" 0755 || abandon_unit "the new binary could not be put in place"

if restart_and_verify "$start" "$before" "$listen"; then
  # Only a start that proved the beacon came up reaches this line, so the document carries the
  # address the unit was started with and the identity that proof produced.
  publish_document
  [ -n "$before" ] ||
    say "this is the beacon's first start: $document now holds the address and the identity clients pin"
  exit 0
fi

warn "the restart was not verified"
if [ -x "$previous" ]; then
  # roll_back restarts the unit, so it needs no stop of its own; if that restart fails too,
  # give_up stops it and names the fact.
  roll_back "$before"
  die "rolled back to the previous binary: the new one was not verified"
fi

# Nothing to go back to, and a binary that cannot start must not survive this run — nor become
# the next deploy's rollback target. It goes before the unit, so that a failure removing the
# unit cannot leave it behind. Stopped first: removing the unit does not stop a process that is
# still running, and a beacon alive with no unit on disk is the one state nothing here could
# explain.
sudo -n systemctl stop "$unit" ||
  die "the unit could not be stopped: the new binary and the unit are left for a person"
rm -f "$binary" || die "$binary could not be removed"
restore_unit
die "there was no previous binary to go back to: the new binary is removed and the beacon is stopped"
