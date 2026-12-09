#!/usr/bin/env bash
# The deploy script's paths that decide what the owner's host is left holding, run against
# stubs of the host's tools.
#
#   bash deploy/beacon-deploy.test.sh
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

fail() {
  printf 'FAIL: %s\n' "$*" >&2
  exit 1
}
have() { [ -e "$1" ] || fail "$2"; }
lack() { [ ! -e "$1" ] || fail "$2"; }

# --- the host's tools, as the script uses them -----------------------------
mkdir -p "$work/stub"

# `-l` is the authorization probe: it denies a command named in `sudo_denies`, so a rule
# that covers only part of what the deploy needs is one of the cases below.
cat > "$work/stub/sudo" <<'EOF'
#!/bin/sh
[ "$1" = "-n" ] && shift
if [ "$1" = "-l" ]; then
  shift
  if [ -f "$SIMSTATE/sudo_denies" ]; then
    for denied in $(cat "$SIMSTATE/sudo_denies"); do
      case "$*" in *"$denied"*) exit 1 ;; esac
    done
  fi
  exit 0
fi
exec "$@"
EOF

# `no_journal` puts the account outside the group that may read the journal.
cat > "$work/stub/id" <<'EOF'
#!/bin/sh
case "$*" in
  "-u") echo 1000 ;;
  "-u "*) exit 0 ;;
  "-nG") [ -f "$SIMSTATE/no_journal" ] && echo "users" || echo "users systemd-journal" ;;
  *) exit 1 ;;
esac
EOF

# GNU spellings, whatever the host's own stat speaks: try the script's own form first, and
# translate only where it is not understood. BSD's `%Lp` drops the setuid and sticky bits, so
# the mode is taken from `%p` — file type first — and its last four digits kept.
cat > "$work/stub/stat" <<'EOF'
#!/bin/sh
if /usr/bin/stat -c '%a' / >/dev/null 2>&1; then
  exec /usr/bin/stat "$@"
fi
case "$2" in
  %U) exec /usr/bin/stat -f '%Su' "$3" ;;
  %a) p=$(/usr/bin/stat -f '%p' "$3") && echo "${p: -4}" ;;
esac
EOF

# Ownership is the one thing a sandbox cannot hand out; the mode and the copy are what the
# script's logic depends on. `install_fails` breaks the one install that writes a root-owned
# file — the unit's — and `copy_fails` the deploy account's own copy of the binary.
# `previous_copy_fails` breaks the copy of the running binary to the rollback target, and
# `restore_fails` the second root-owned install: the one that puts the previous unit back.
# `document_fails` breaks the install that writes the published document.
cat > "$work/stub/install" <<'EOF'
#!/bin/bash
[ -f "$SIMSTATE/install_fails" ] && case "$*" in *"-o root"*) exit 1 ;; esac
[ -f "$SIMSTATE/copy_fails" ] && case "$*" in *mahbot-beacon-server.next*) exit 1 ;; esac
[ -f "$SIMSTATE/previous_copy_fails" ] &&
  case "$*" in *mahbot-beacon-server.previous.next*) exit 1 ;; esac
[ -f "$SIMSTATE/document_fails" ] && case "$*" in *beacon.json.next*) exit 1 ;; esac
if [ -f "$SIMSTATE/restore_fails" ] && case "$*" in *"-o root"*) true ;; *) false ;; esac; then
  n=$(( $(cat "$SIMSTATE/root_installs" 2>/dev/null || echo 0) + 1 ))
  echo "$n" > "$SIMSTATE/root_installs"
  [ "$n" -ge 2 ] && exit 1
fi
args=()
while [ $# -gt 0 ]; do
  case "$1" in
    -o|-g) shift 2 ;;
    *) args+=("$1"); shift ;;
  esac
done
exec /usr/bin/install "${args[@]}"
EOF

# One flag per unit state: `active`, `loadstate`, `show_fails`, `restart_fails`, `never_active`,
# `stop_fails`, `reload_fails`, `silent`, `bad_identity`, `bad_address`, and `journal` holding the
# lines the beacon would have printed. The identity it comes up as is read from the binary, so a
# build marked BAD is a beacon that came back as somebody else. `reload_fails` breaks one
# `daemon-reload` and then works, so a restore after it can still succeed.
cat > "$work/stub/systemctl" <<'EOF'
#!/bin/sh
S=$SIMSTATE
case "$1" in
  show) [ -f "$S/show_fails" ] && exit 1; cat "$S/loadstate" 2>/dev/null || echo loaded ;;
  is-active) [ -f "$S/active" ] && exit 0 || exit 3 ;;
  reset-failed) ;;
  daemon-reload)
    if [ -f "$S/reload_fails" ]; then rm -f "$S/reload_fails"; exit 1; fi
    ;;
  restart)
    [ -f "$S/restart_fails" ] && exit 1
    # `never_active`: the restart job succeeds and the process is gone before anything asks.
    [ -f "$S/never_active" ] && exit 0
    : > "$S/active"
    # A unit that comes up and says nothing is a beacon nothing can verify.
    [ -f "$S/silent" ] && exit 0
    fp=$SIMIDENTITY
    [ -f "$S/bad_identity" ] && fp=abc123
    grep -q BAD "$SIMBINARY" 2>/dev/null && fp=$SIMOTHER
    addr=$SIMADDRESS
    [ -f "$S/bad_address" ] && addr=203.0.113.9:4433
    { echo "identity $fp"; echo "listening on $addr"; } >> "$S/journal"
    # `journal_lost`: the journal goes unreadable once this restart has written to it.
    [ -f "$S/journal_lost" ] && : > "$S/journal_unreadable"
    ;;
  stop)
    [ -f "$S/stop_fails" ] && exit 1
    rm -f "$S/active"
    ;;
  status) echo "status" ;;
esac
exit 0
EOF

# The cursor is the journal's line count at the time it was taken, so `--after-cursor` really
# returns only what the last restart wrote. `journal_unreadable` breaks every read.
cat > "$work/stub/journalctl" <<'EOF'
#!/bin/sh
S=$SIMSTATE
[ -f "$S/journal_unreadable" ] && exit 1
for a in "$@"; do
  case "$a" in
    --show-cursor)
      # `cursor_fails`: the journal cannot be positioned, so a restart cannot be judged.
      [ -f "$S/cursor_fails" ] && exit 1
      n=$(wc -l < "$S/journal" 2>/dev/null || echo 0)
      [ "$n" -gt 0 ] && echo "-- cursor: $n"
      exit 0
      ;;
    --after-cursor=*)
      from=${a#--after-cursor=}
      [ -f "$S/journal" ] && tail -n "+$((from + 1))" "$S/journal"
      exit 0
      ;;
  esac
done
[ -s "$S/journal" ] && cat "$S/journal"
exit 0
EOF

# The wait loop's own pacing: nothing in a sandbox needs to wait for it.
printf '#!/bin/sh\nexit 0\n' > "$work/stub/sleep"

chmod +x "$work/stub/"*

# --- a fresh host per case -------------------------------------------------
sandbox() {
  chmod -R u+rwx "$work/root" "$work/opt" "$work/peers" 2>/dev/null || true
  rm -rf "$work/opt" "$work/etc" "$work/root" "$work/state" "$work/unit" "$work/unit-holder" \
    "$work/holder" "$work/peers" "$work/deploy.sh"
  mkdir -p "$work/opt/bin" "$work/etc" "$work/root" "$work/state" "$work/peers"
  chmod 700 "$work/root"
  chmod 755 "$work/peers"
  sed -e "s#/opt/mahbot-beacon#$work/opt#g" -e "s#/etc/systemd/system#$work/etc#g" \
    -e "s#/var/lib/mahbot-peers#$work/peers#g" \
    "$here/beacon-deploy.sh" > "$work/deploy.sh"
  # The sandbox is a rewrite of the script's own host paths; if any spelling changes, say so
  # here rather than running the real one against the real host.
  grep -q "$work/opt" "$work/deploy.sh" || fail "the sandbox rewrite of /opt/mahbot-beacon no longer applies"
  grep -q "$work/etc" "$work/deploy.sh" || fail "the sandbox rewrite of /etc/systemd/system no longer applies"
  grep -q "$work/peers" "$work/deploy.sh" || fail "the sandbox rewrite of /var/lib/mahbot-peers no longer applies"
  sed -e "s/^User=.*/User=$(id -un)/" -e "s/^Group=.*/Group=$(id -gn)/" \
    -e "s#--root /var/lib/mahbot-beacon#--root $work/root#" \
    "$here/mahbot-beacon.service" > "$work/unit"
  grep -q -- "--root $work/root" "$work/unit" ||
    fail "the sandbox rewrite of the unit's --root no longer applies"
  printf '#!/bin/sh\nexit 0\n' > "$work/good"
  printf '#!/bin/sh\n# second\nexit 0\n' > "$work/good2"
  printf '#!/bin/sh\n# BAD\nexit 0\n' > "$work/bad"
  chmod +x "$work/good" "$work/good2" "$work/bad"
}

# The identity a good binary prints and the one a BAD build comes up as; the address is the
# literal the unit starts the beacon on, so the document can be compared exactly.
identity=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
other=fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210
address=178.62.30.96:4433
document=$work/peers/beacon.json

deploy() {
  PATH="$work/stub:$PATH" SIMSTATE="$work/state" SIMBINARY="$work/opt/bin/mahbot-beacon-server" \
    SIMIDENTITY="$identity" SIMOTHER="$other" SIMADDRESS="$address" \
    bash "$work/deploy.sh" "$@"
}

# A deploy whose beacon binds and prints another address, so the document's address can be shown
# to follow the unit rather than a constant in the script.
deploy_on() { # $1 = the address the beacon will say it bound, then the deploy arguments
  local bound=$1
  shift
  address=$bound deploy "$@"
}

# The mode of a path, in the script's own GNU spelling through the same stub.
mode() { PATH="$work/stub:$PATH" stat -c '%a' "$1" | sed 's/^0*//'; }

# A host where the beacon already runs, with one binary kept to go back to.
installed() {
  sandbox
  deploy --unit-file "$work/unit" --binary "$work/good" > "$work/out" 2>&1 ||
    fail "the first deploy of this case failed: $(cat "$work/out")"
  deploy --unit-file "$work/unit" --binary "$work/good" > "$work/out" 2>&1 ||
    fail "the redeploy of this case failed: $(cat "$work/out")"
}

binary=$work/opt/bin/mahbot-beacon-server
previous=$binary.previous

# --- the cases -------------------------------------------------------------
# An option with no value names itself rather than ending in bash's own message.
sandbox
deploy --binary > "$work/out" 2>&1 && fail "a --binary with no path was accepted"
grep -q '^beacon-deploy: --binary needs a path' "$work/out" ||
  fail "a --binary with no path was not named"

sandbox
deploy --unit-file "$work/unit" --binary "$work/good" > "$work/out" 2>&1 ||
  fail "a first deploy failed: $(cat "$work/out")"
have "$binary" "a first deploy installed no binary"
have "$work/etc/mahbot-beacon.service" "a first deploy installed no unit"
lack "$previous" "a first deploy kept a rollback target"
grep -q 'first start' "$work/out" || fail "a first deploy did not say it was the first"
# The document holds exactly the address the unit starts the beacon on and the identity this
# deploy read back, readable by others and never left half written.
printf '{"address":"%s","fingerprint":"%s"}\n' "$address" "$identity" > "$work/expected"
have "$document" "a verified deploy published no document"
cmp -s "$work/expected" "$document" ||
  fail "the document is not the address and identity the deploy proved: $(cat "$document")"
[ "$(mode "$document")" = 644 ] || fail "the document is mode $(mode "$document"), not 0644"
lack "$document.next" "a verified deploy left a half-written document behind"

# The address is the unit's, not a constant in the script: a unit that starts the beacon on
# another address publishes that one, and the beacon's own `listening on` line agrees with it.
sandbox
sed 's/--listen [^ ]*/--listen 192.0.2.10:5000/' "$work/unit" > "$work/unit-other"
deploy_on 192.0.2.10:5000 --unit-file "$work/unit-other" --binary "$work/good" > "$work/out" 2>&1 ||
  fail "a deploy on another address failed: $(cat "$work/out")"
printf '{"address":"192.0.2.10:5000","fingerprint":"%s"}\n' "$identity" > "$work/expected"
cmp -s "$work/expected" "$document" ||
  fail "the document did not take the address the unit starts the beacon on: $(cat "$document")"

deploy --unit-file "$work/unit" --binary "$work/good" > "$work/out" 2>&1 ||
  fail "a redeploy failed: $(cat "$work/out")"
have "$previous" "a redeploy kept no rollback target"

cp "$binary" "$work/before"
cp "$document" "$work/before-doc"
deploy --unit-file "$work/unit" --binary "$work/bad" > "$work/out" 2>&1 &&
  fail "a binary that comes up as somebody else was accepted"
cmp -s "$work/before" "$binary" || fail "a failed deploy did not put the previous binary back"
lack "$previous" "a rolled-back deploy left a spent target"
cmp -s "$work/before-doc" "$document" || fail "a failed deploy changed the document"

installed
cp "$document" "$work/before-doc"
deploy --rollback > "$work/out" 2>&1 || fail "--rollback failed: $(cat "$work/out")"
lack "$previous" "--rollback left its spent target behind"
cmp -s "$work/before-doc" "$document" || fail "--rollback changed the document"
deploy --rollback > "$work/out" 2>&1 && fail "a second --rollback found a target to roll back to"
have "$binary" "a refused rollback removed the binary"

# A rollback writes nothing and must work after a person has removed the document directory.
installed
rm -rf "$work/peers"
deploy --rollback > "$work/out" 2>&1 || fail "a rollback without the document directory failed: $(cat "$work/out")"
lack "$work/peers" "a rollback without the document directory created it"
lack "$document" "a rollback without the document directory wrote a document"

# A first deploy that fails while the service is up: stopped first, then nothing is left.
sandbox
touch "$work/state/active" "$work/state/restart_fails"
deploy --unit-file "$work/unit" --binary "$work/good" > "$work/out" 2>&1 &&
  fail "a first deploy whose service never starts was accepted"
lack "$work/etc/mahbot-beacon.service" "a failed first deploy left its unit installed"
lack "$binary" "a failed first deploy left its binary"
lack "$work/opt/mahbot-beacon.service" "a failed first deploy left its unit copy"
lack "$work/state/active" "a failed first deploy left the service running"

# A first deploy that cannot come up and cannot be stopped says which of the two it observed,
# and leaves the binary for a person rather than removing it from under a live process.
sandbox
touch "$work/state/active" "$work/state/restart_fails" "$work/state/stop_fails"
deploy --unit-file "$work/unit" --binary "$work/good" > "$work/out" 2>&1 &&
  fail "a first deploy that could not stop the service was accepted"
grep -q 'could not be stopped' "$work/out" || fail "a stop that failed was not named"
have "$binary" "a deploy that could not stop the service removed the binary anyway"
have "$work/etc/mahbot-beacon.service" "a deploy that could not stop the service removed the unit anyway"
have "$work/state/active" "a stop that failed still marked the service stopped"

# A redeploy whose restart fails is not a beacon that came up as somebody else: the binary
# goes back, the unit is stopped, and the deploy says a person is needed.
installed
cp "$binary" "$work/before"
touch "$work/state/restart_fails"
deploy --unit-file "$work/unit" --binary "$work/good2" > "$work/out" 2>&1 &&
  fail "a redeploy whose service will not restart was accepted"
grep -q 'needs a person' "$work/out" || fail "a failed restart did not say a person is needed"
lack "$work/state/active" "a failed restart left the service marked running"
cmp -s "$work/before" "$binary" || fail "a failed restart left the new binary in place"
have "$previous" "a deploy that gave up left no rollback target"

# A give-up that cannot stop the unit names that rather than claiming it is stopped.
installed
cp "$binary" "$work/before"
touch "$work/state/restart_fails" "$work/state/stop_fails"
deploy --unit-file "$work/unit" --binary "$work/good2" > "$work/out" 2>&1 &&
  fail "a redeploy that could neither restart nor stop was accepted"
grep -q 'the unit could not be stopped' "$work/out" ||
  fail "a failed stop during a give-up was not named"
cmp -s "$work/before" "$binary" || fail "a give-up that could not stop left the new binary in place"
have "$work/state/active" "a stop that failed still marked the service stopped"

# A beacon installed but never redeployed has no binary to go back to.
sandbox
deploy --unit-file "$work/unit" --binary "$work/good" > /dev/null 2>&1
deploy --rollback > "$work/out" 2>&1 && fail "--rollback with nothing to roll back to was accepted"
grep -q 'no previous binary' "$work/out" || fail "an empty rollback target was not named"
have "$binary" "a refused rollback removed the binary"
have "$work/etc/mahbot-beacon.service" "a refused rollback removed the unit"

# A rollback whose previous binary starts but never answers is the one path where giving up
# is the only thing that stops the unit.
installed
touch "$work/state/silent"
deploy --rollback > "$work/out" 2>&1 && fail "a rollback to a silent binary was accepted"
grep -q 'needs a person' "$work/out" || fail "a rollback that did not come back did not say a person is needed"
lack "$work/state/active" "a rollback that gave up left the service running"
have "$previous" "a rollback that gave up spent its target"

# A journal that goes unreadable once the restart has written to it is a beacon that cannot be
# proven to have come back: the previous binary still goes back, and the unit is stopped when
# that cannot be verified either.
installed
cp "$binary" "$work/before"
touch "$work/state/journal_lost"
deploy --unit-file "$work/unit" --binary "$work/good2" > "$work/out" 2>&1 &&
  fail "a deploy whose journal went unreadable was accepted"
grep -q 'the journal of mahbot-beacon could not be read' "$work/out" ||
  fail "a journal that could not be read after the restart was not named"
cmp -s "$work/before" "$binary" || fail "a deploy that could not verify left the new binary in place"
have "$previous" "a deploy that could not verify spent its rollback target"
lack "$work/state/active" "a deploy that could not verify left the service running"

# A journal that cannot be positioned stops the deploy before it touches anything: nothing is
# disturbed, and nothing is blamed for a failure that is the journal's.
installed
cp "$binary" "$work/before"
touch "$work/state/cursor_fails"
deploy --unit-file "$work/unit" --binary "$work/good" > "$work/out" 2>&1 &&
  fail "a deploy that could not read the journal's position was accepted"
grep -q 'no journal position could be read' "$work/out" || fail "an unreadable journal position was not named"
cmp -s "$work/before" "$binary" || fail "a deploy that could not verify replaced the binary"
have "$work/state/active" "a deploy that could not verify stopped the service"

# A copy that fails must not move a stale file into the binary's place, and must not leave
# the unit this run installed: a first deploy that did would leave a unit with no binary
# under it, and a redeploy a new unit running the old binary.
sandbox
printf 'stale\n' > "$binary.next"
touch "$work/state/copy_fails"
deploy --unit-file "$work/unit" --binary "$work/good" > "$work/out" 2>&1 &&
  fail "a deploy whose binary copy failed was accepted"
grep -q 'could not be put in place' "$work/out" || fail "a failed binary copy was not named"
lack "$binary" "a failed copy moved a stale file into the binary's place"
lack "$binary.next" "a failed copy left its half-written file behind"
lack "$work/etc/mahbot-beacon.service" "a failed first deploy left its unit installed"
lack "$work/opt/mahbot-beacon.service" "a failed first deploy left its unit copy"
grep -q 'was not restarted' "$work/out" || fail "a failed copy did not say the service was left alone"

installed
sed 's/^Description=.*/Description=changed/' "$work/unit" > "$work/unit2"
cp "$binary" "$work/before"
touch "$work/state/copy_fails"
deploy --unit-file "$work/unit2" --binary "$work/good2" > "$work/out" 2>&1 &&
  fail "a redeploy whose binary copy failed was accepted"
cmp -s "$work/before" "$binary" || fail "a failed copy changed the binary"
cmp -s "$work/unit" "$work/etc/mahbot-beacon.service" ||
  fail "a failed copy did not put the previous unit back"
have "$work/state/active" "a failed copy stopped the service"

# A deploy that cannot keep the running binary as the one to go back to does not start: the
# unit this run installed goes back and the service is left alone.
installed
sed 's/^Description=.*/Description=changed/' "$work/unit" > "$work/unit2"
cp "$binary" "$work/before"
touch "$work/state/previous_copy_fails"
deploy --unit-file "$work/unit2" --binary "$work/good2" > "$work/out" 2>&1 &&
  fail "a deploy that could not keep the running binary was accepted"
grep -q 'the running binary could not be copied to' "$work/out" ||
  fail "a failed copy to the rollback target was not named"
cmp -s "$work/before" "$binary" || fail "a failed copy to the rollback target changed the binary"
cmp -s "$work/unit" "$work/etc/mahbot-beacon.service" ||
  fail "a failed copy to the rollback target left the new unit installed"
have "$work/state/active" "a failed copy to the rollback target stopped the service"

# A service that comes up and says nothing is never verified, and the wait ends by saying so.
# The new binary does not survive it and neither does the service.
installed
cp "$binary" "$work/before"
touch "$work/state/silent"
deploy --unit-file "$work/unit" --binary "$work/good2" > "$work/out" 2>&1 &&
  fail "a service that never answers was accepted"
grep -q 'did not prove it came back' "$work/out" || fail "a silent service was reported as something else"
cmp -s "$work/before" "$binary" || fail "a silent beacon left the new binary in place"
lack "$work/state/active" "a deploy that gave up left the service running"

# A restart that succeeds while the unit is not active proves nothing either: the deploy says
# it did not prove the beacon came back.
sandbox
touch "$work/state/never_active"
deploy --unit-file "$work/unit" --binary "$work/good" > "$work/out" 2>&1 &&
  fail "a deploy whose unit never became active was accepted"
grep -q 'did not prove it came back' "$work/out" ||
  fail "a unit that never became active was not reported as unproven"
lack "$work/state/active" "a deploy whose unit never became active left it marked running"

sandbox
echo bad-setting > "$work/state/loadstate"
deploy --unit-file "$work/unit" --binary "$work/good" > "$work/out" 2>&1 &&
  fail "a unit that does not load was accepted"
grep -q 'does not load' "$work/out" || fail "a unit that does not load was not named"
lack "$work/etc/mahbot-beacon.service" "a unit that does not load was left installed"
lack "$binary" "a deploy that installed no unit installed its binary anyway"

# A host whose systemd cannot be asked whether the unit loads is a deploy that cannot tell,
# and it says so rather than blaming the unit.
sandbox
touch "$work/state/show_fails"
deploy --unit-file "$work/unit" --binary "$work/good" > "$work/out" 2>&1 &&
  fail "a deploy that could not read the unit's load state was accepted"
grep -q 'could not say whether' "$work/out" || fail "an unreadable load state was not named"
lack "$work/etc/mahbot-beacon.service" "a deploy that could not judge the unit left it installed"

# A unit that cannot be written at all is not a deploy that succeeded, and it leaves neither
# the unit it installed nor its binary behind.
sandbox
touch "$work/state/install_fails"
deploy --unit-file "$work/unit" --binary "$work/good" > "$work/out" 2>&1 &&
  fail "a unit that could not be installed was accepted"
grep -q 'could not be written as' "$work/out" || fail "a failed unit install was not named"
lack "$work/etc/mahbot-beacon.service" "a unit that could not be installed was left installed"
lack "$work/opt/mahbot-beacon.service" "a failed unit install left its unit copy"
lack "$binary" "a deploy that installed no unit installed its binary anyway"

# A restore that cannot put the previous unit back is named as that: the deploy does not claim
# the host is as it was. The new unit was installed before the failure and stays installed.
installed
sed 's/^Description=.*/Description=changed/' "$work/unit" > "$work/unit2"
cp "$binary" "$work/before"
touch "$work/state/copy_fails" "$work/state/restore_fails"
deploy --unit-file "$work/unit2" --binary "$work/good2" > "$work/out" 2>&1 &&
  fail "a deploy whose restore failed was accepted"
grep -q 'the previous unit could not be put back' "$work/out" ||
  fail "a failed restore of the previous unit was not named"
grep -q 'Description=changed' "$work/etc/mahbot-beacon.service" ||
  fail "a failed restore did not leave the unit it could not put back in place"
cmp -s "$work/before" "$binary" || fail "a failed restore changed the binary"
have "$work/state/active" "a failed restore stopped the service"

# A unit that was written and not reloaded is not a unit that could not be installed: the
# message says which, and the unit this run replaced goes back.
installed
sed 's/^Description=.*/Description=changed/' "$work/unit" > "$work/unit2"
cp "$binary" "$work/before"
touch "$work/state/reload_fails"
deploy --unit-file "$work/unit2" --binary "$work/good2" > "$work/out" 2>&1 &&
  fail "a unit systemd did not reload was accepted"
grep -q 'did not reload it' "$work/out" || fail "a unit that was not reloaded was not named"
cmp -s "$work/unit" "$work/etc/mahbot-beacon.service" ||
  fail "a unit that was not reloaded did not leave the previous one installed"
cmp -s "$work/before" "$binary" || fail "a unit that was not reloaded changed the binary"
have "$work/state/active" "a unit that was not reloaded disturbed the service"

# A journal the account cannot read is a deploy that cannot prove the identity it is about to
# disturb: it stops at that read, before it touches the host.
installed
cp "$binary" "$work/before"
touch "$work/state/journal_unreadable"
deploy --unit-file "$work/unit" --binary "$work/good2" > "$work/out" 2>&1 &&
  fail "a deploy that could not read the journal was accepted"
grep -q 'could not be read for its identity line' "$work/out" ||
  fail "an unreadable journal was not named"
cmp -s "$work/before" "$binary" || fail "a deploy that could not read the journal replaced the binary"
have "$work/state/active" "a deploy that could not read the journal disturbed the service"

# A rollback runs whatever the journal holds: a journal it cannot read still gets the binary
# back, and the verification that cannot run is what leaves the unit stopped.
installed
deploy --unit-file "$work/unit" --binary "$work/good2" > "$work/out" 2>&1 ||
  fail "the deploy of the second binary failed: $(cat "$work/out")"
touch "$work/state/journal_unreadable"
deploy --rollback > "$work/out" 2>&1 && fail "a rollback with an unreadable journal was accepted"
cmp -s "$work/good" "$binary" ||
  fail "a rollback with an unreadable journal did not put the previous binary back"
have "$previous" "a rollback that could not verify spent its target"
lack "$work/state/active" "a rollback that could not verify left the service running"
grep -q 'could not be verified' "$work/out" || fail "a rollback with an unreadable journal did not name it"
grep -q 'proves the beacon answers' "$work/out" &&
  fail "a rollback with an unreadable journal claimed a proof it did not make"

# A rollback whose previous binary cannot be put back names that and leaves the unit alone:
# the new binary is still what is installed, and nothing has been restarted.
installed
deploy --unit-file "$work/unit" --binary "$work/good2" > "$work/out" 2>&1 ||
  fail "the deploy of the second binary failed: $(cat "$work/out")"
touch "$work/state/copy_fails"
deploy --rollback > "$work/out" 2>&1 && fail "a rollback whose binary copy failed was accepted"
grep -q 'the previous binary could not be put back' "$work/out" ||
  fail "a failed rollback copy was not named"
cmp -s "$work/good2" "$binary" || fail "a failed rollback copy changed the binary"
have "$previous" "a failed rollback copy spent its target"
have "$work/state/active" "a failed rollback copy stopped the service"

sandbox
printf '#!/bin/sh\nexit 1\n' > "$work/broken"
chmod +x "$work/broken"
deploy --unit-file "$work/unit" --binary "$work/broken" > "$work/out" 2>&1 &&
  fail "a binary that does not run here was accepted"
lack "$binary" "a binary that does not run here was installed anyway"

sandbox
chmod 300 "$work/root"
deploy --unit-file "$work/unit" --binary "$work/good" > "$work/out" 2>&1 &&
  fail "a key root its owner cannot read was accepted"
grep -q 'must be able to read' "$work/out" || fail "an unreadable key root was not named"
lack "$binary" "a refused deploy installed its binary"

# A key root under a holder anyone can write in can be replaced entry by entry, so the holder
# is judged too; a sticky holder is the one allowance.
sandbox
mkdir -p "$work/holder/root"
chmod 700 "$work/holder/root"
chmod 777 "$work/holder"
sed "s#--root $work/root#--root $work/holder/root#" "$work/unit" > "$work/unit-holder"
deploy --unit-file "$work/unit-holder" --binary "$work/good" > "$work/out" 2>&1 &&
  fail "a key root under a holder anyone can write in was accepted"
grep -q 'group and others must not be able to write' "$work/out" ||
  fail "the holder's mode was not named"
lack "$binary" "a refused deploy installed its binary"
chmod 1777 "$work/holder"
deploy --unit-file "$work/unit-holder" --binary "$work/good" > "$work/out" 2>&1 ||
  fail "a key root under a sticky holder was refused: $(cat "$work/out")"

installed
: > "$work/state/journal"
cp "$binary" "$work/before"
deploy --unit-file "$work/unit" --binary "$work/bad" > "$work/out" 2>&1 &&
  fail "a deploy with no identity to compare against was accepted"
cmp -s "$work/before" "$binary" || fail "a refused deploy disturbed the binary"
deploy --rollback > "$work/out" 2>&1 || fail "--rollback with an empty journal failed: $(cat "$work/out")"
grep -q 'proves the beacon answers' "$work/out" ||
  fail "--rollback did not say what an empty journal leaves it proving"

# A changed unit is installed and the one it replaced is kept; a deploy that changes the
# unit and then fails puts that one back.
installed
sed 's/^Description=.*/Description=changed/' "$work/unit" > "$work/unit2"
deploy --unit-file "$work/unit2" --binary "$work/good" > "$work/out" 2>&1 ||
  fail "a deploy with a changed unit failed: $(cat "$work/out")"
grep -q 'Description=changed' "$work/etc/mahbot-beacon.service" ||
  fail "a changed unit was not installed"
have "$work/opt/mahbot-beacon.service.previous" "a changed unit kept no copy of the one it replaced"

deploy --unit-file "$work/unit" --binary "$work/bad" > "$work/out" 2>&1 &&
  fail "a binary that comes up as somebody else was accepted"
grep -q 'Description=changed' "$work/etc/mahbot-beacon.service" ||
  fail "a failed deploy did not put the previous unit back"

# A deploy that changes the unit's address and then fails puts the previous unit back and starts
# it: the rollback is not judged against the address of the unit it just replaced.
installed
sed 's/--listen [^ ]*/--listen 192.0.2.10:5000/' "$work/unit" > "$work/unit-other"
cp "$binary" "$work/before"
deploy_on 192.0.2.10:5000 --unit-file "$work/unit-other" --binary "$work/bad" > "$work/out" 2>&1 &&
  fail "a deploy that changed the address and came up as somebody else was accepted"
cmp -s "$work/before" "$binary" || fail "a failed address change did not put the previous binary back"
cmp -s "$work/unit" "$work/etc/mahbot-beacon.service" ||
  fail "a failed address change did not put the previous unit back"
have "$work/state/active" "a failed address change stopped the service"

# The document's directory is the admin's: a publishing deploy refuses when it is absent, not
# writable by the account, or closed to others, and touches nothing.
sandbox
rmdir "$work/peers"
deploy --unit-file "$work/unit" --binary "$work/good" > "$work/out" 2>&1 &&
  fail "a deploy without the document directory was accepted"
grep -q "$work/peers is not there" "$work/out" ||
  fail "an absent document directory was not named"
lack "$work/peers" "a refused deploy created the document directory"
lack "$binary" "a refused deploy installed its binary"

sandbox
chmod 500 "$work/peers"
deploy --unit-file "$work/unit" --binary "$work/good" > "$work/out" 2>&1 &&
  fail "a deploy into an unwritable document directory was accepted"
grep -q "$work/peers is not writable" "$work/out" ||
  fail "an unwritable document directory was not named"
lack "$binary" "a refused deploy installed its binary"

sandbox
chmod 700 "$work/peers"
deploy --unit-file "$work/unit" --binary "$work/good" > "$work/out" 2>&1 &&
  fail "a document directory others cannot read was accepted"
grep -q 'others must be able to read and search' "$work/out" ||
  fail "a document directory others cannot read was not named"
lack "$binary" "a refused deploy installed its binary"

sandbox
chmod 777 "$work/peers"
deploy --unit-file "$work/unit" --binary "$work/good" > "$work/out" 2>&1 &&
  fail "a document directory anyone can write in was accepted"
grep -q 'or the document could be replaced' "$work/out" ||
  fail "a world-writable document directory was not named"
lack "$binary" "a refused deploy installed its binary"

# The address the document publishes must be one a client can dial: the wildcard is refused.
sandbox
sed 's/--listen [^ ]*/--listen 0.0.0.0:4433/' "$work/unit" > "$work/unit-wild"
deploy --unit-file "$work/unit-wild" --binary "$work/good" > "$work/out" 2>&1 &&
  fail "a unit that binds the wildcard was accepted"
grep -q 'binds the wildcard' "$work/out" || fail "a wildcard listen address was not named"
lack "$binary" "a refused deploy installed its binary"

# An out-of-range octet, a port outside 1-65535, and anything that is not a literal IPv4 address
# are refused too: the document publishes an address and a port a client can dial.
for bad in 999.1.1.1:4433 178.62.30.96:0 beacon.example:4433; do
  sandbox
  sed "s/--listen [^ ]*/--listen $bad/" "$work/unit" > "$work/unit-bad"
  deploy --unit-file "$work/unit-bad" --binary "$work/good" > "$work/out" 2>&1 &&
    fail "$bad: a unit with an address a client cannot dial was accepted"
  lack "$binary" "$bad: a refused deploy installed its binary"
done

# An identity that is not sixty-four lowercase hex is not written: the deploy fails after the
# beacon is up, and no document appears.
sandbox
touch "$work/state/bad_identity"
deploy --unit-file "$work/unit" --binary "$work/good" > "$work/out" 2>&1 &&
  fail "an identity that is not sixty-four lowercase hex was accepted"
grep -q 'sixty-four lowercase hexadecimal' "$work/out" ||
  fail "an identity of the wrong shape was not named"
lack "$document" "a deploy with an identity of the wrong shape wrote a document"

# The address written is the one the beacon bound: the journal's `listening on` line is the
# beacon's own word, and a disagreement is not a verified deploy.
sandbox
touch "$work/state/bad_address"
deploy --unit-file "$work/unit" --binary "$work/good" > "$work/out" 2>&1 &&
  fail "a beacon listening on another address was accepted"
grep -q 'listening on 203.0.113.9:4433, and the unit starts it on 178.62.30.96:4433' "$work/out" ||
  fail "a beacon on another address was not named"
lack "$document" "a deploy whose beacon bound another address wrote a document"

# A document that cannot be written leaves the previous one in place, and the half-written file a
# failed install would have left is taken with it.
installed
cp "$document" "$work/before-doc"
printf 'stale\n' > "$document.next"
touch "$work/state/document_fails"
deploy --unit-file "$work/unit" --binary "$work/good2" > "$work/out" 2>&1 &&
  fail "a deploy whose document write failed was accepted"
grep -q 'could not be written' "$work/out" || fail "a failed document write was not named"
cmp -s "$work/before-doc" "$document" || fail "a failed document write changed the document"
lack "$document.next" "a failed document write left a half-written file"

# Both directories the deploy writes in are the account's, and each names itself when it is not.
for path in "$work/opt" "$work/opt/bin"; do
  sandbox
  chmod 500 "$path"
  deploy --unit-file "$work/unit" --binary "$work/good" > "$work/out" 2>&1 &&
    fail "$path: a directory the account cannot write in was accepted"
  grep -q 'is not writable' "$work/out" || fail "$path: an unwritable directory was not named"
  lack "$binary" "$path: a refused deploy installed its binary"
done

# A sudo rule missing a command is named before anything is installed.
sandbox
echo restart > "$work/state/sudo_denies"
deploy --unit-file "$work/unit" --binary "$work/good" > "$work/out" 2>&1 &&
  fail "a sudo rule that cannot restart the service was accepted"
grep -q 'systemctl restart' "$work/out" || fail "the missing sudo command was not named"
lack "$binary" "a deploy with an incomplete sudo rule installed its binary anyway"

# An account outside systemd-journal cannot read the unit's log, so the deploy says so.
sandbox
touch "$work/state/no_journal"
deploy --unit-file "$work/unit" --binary "$work/good" > "$work/out" 2>&1 &&
  fail "an account that cannot read the journal was accepted"
grep -q 'systemd-journal' "$work/out" || fail "the missing journal group was not named"
lack "$binary" "a refused deploy installed its binary"

printf 'the deploy paths checked above held\n'
