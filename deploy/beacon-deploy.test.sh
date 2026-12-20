#!/usr/bin/env bash
# The deploy script's paths that decide what the owner's host is left holding, against stubs.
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

mkdir -p "$work/stub"

# `-l` denies a command named in `sudo_denies`: a rule covering only part of the deploy is caught.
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

cat > "$work/stub/id" <<'EOF'
#!/bin/sh
case "$*" in
  "-u") echo 1000 ;;
  "-u "*) exit 0 ;;
  "-nG") [ -f "$SIMSTATE/no_journal" ] && echo "users" || echo "users systemd-journal" ;;
  *) exit 1 ;;
esac
EOF

# GNU spellings whatever the host's stat speaks; BSD's `%Lp` drops setuid, so `%p` is kept.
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

# Ownership is what a sandbox cannot hand out; each `*_fails` flag breaks one install or copy.
cat > "$work/stub/install" <<'EOF'
#!/bin/bash
[ -f "$SIMSTATE/install_fails" ] && case "$*" in *"-o root"*) exit 1 ;; esac
[ -f "$SIMSTATE/copy_fails" ] && case "$*" in *mahbot-beacon-server.next*) exit 1 ;; esac
[ -f "$SIMSTATE/previous_copy_fails" ] &&
  case "$*" in *mahbot-beacon-server.previous.next*) exit 1 ;; esac
[ -f "$SIMSTATE/saved_copy_fails" ] &&
  case "$*" in *mahbot-beacon-server.rollback.next*) exit 1 ;; esac
[ -f "$SIMSTATE/saved_restore_fails" ] &&
  case "$*" in *"mahbot-beacon-server.rollback "*) exit 1 ;; esac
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

# One flag per unit state; `journal` holds the lines the beacon would have printed.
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
    [ -f "$S/never_active" ] && exit 0
    if [ -f "$S/old_binary_cannot_read_key" ] && grep -q OLDKEY "$SIMBINARY" 2>/dev/null; then
      rm -f "$S/active"
      exit 0
    fi
    : > "$S/active"
    [ -f "$S/silent" ] && exit 0
    fp=$SIMIDENTITY
    [ -f "$S/bad_identity" ] && fp=abc123
    grep -q BAD "$SIMBINARY" 2>/dev/null && fp=$SIMOTHER
    [ -f "$S/new_identity" ] && fp=$SIMOTHER
    addr=$SIMADDRESS
    [ -f "$S/bad_address" ] && addr=203.0.113.9:4433
    { echo "identity $fp"; echo "listening on $addr"; } >> "$S/journal"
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

# The cursor is the journal's line count, so `--after-cursor` returns only the last restart's.
cat > "$work/stub/journalctl" <<'EOF'
#!/bin/sh
S=$SIMSTATE
[ -f "$S/journal_unreadable" ] && exit 1
for a in "$@"; do
  case "$a" in
    --show-cursor)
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

printf '#!/bin/sh\nexit 0\n' > "$work/stub/sleep"

chmod +x "$work/stub/"*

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
  # A host path whose spelling changed must fail here, not run the real one against the host.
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
  printf '#!/bin/sh\n# OLDKEY\nexit 0\n' > "$work/oldkey"
  chmod +x "$work/good" "$work/good2" "$work/bad" "$work/oldkey"
}

identity=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
other=fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210
address=178.62.30.96:4433
document=$work/peers/beacon.json

deploy() {
  PATH="$work/stub:$PATH" SIMSTATE="$work/state" SIMBINARY="$work/opt/bin/mahbot-beacon-server" \
    SIMIDENTITY="$identity" SIMOTHER="$other" SIMADDRESS="$address" \
    bash "$work/deploy.sh" "$@"
}

deploy_on() { # $1 = the address the beacon will say it bound, then the deploy arguments
  local bound=$1
  shift
  address=$bound deploy "$@"
}

mode() { PATH="$work/stub:$PATH" stat -c '%a' "$1" | sed 's/^0*//'; }

installed() {
  sandbox
  deploy --unit-file "$work/unit" --binary "$work/good" > "$work/out" 2>&1 ||
    fail "the first deploy of this case failed: $(cat "$work/out")"
  deploy --unit-file "$work/unit" --binary "$work/good" > "$work/out" 2>&1 ||
    fail "the redeploy of this case failed: $(cat "$work/out")"
}

binary=$work/opt/bin/mahbot-beacon-server
previous=$binary.previous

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
printf '{"address":"%s","fingerprint":"%s"}\n' "$address" "$identity" > "$work/expected"
have "$document" "a verified deploy published no document"
cmp -s "$work/expected" "$document" ||
  fail "the document is not the address and identity the deploy proved: $(cat "$document")"
[ "$(mode "$document")" = 644 ] || fail "the document is mode $(mode "$document"), not 0644"
lack "$document.next" "a verified deploy left a half-written document behind"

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

sandbox
touch "$work/state/active" "$work/state/restart_fails"
deploy --unit-file "$work/unit" --binary "$work/good" > "$work/out" 2>&1 &&
  fail "a first deploy whose service never starts was accepted"
lack "$work/etc/mahbot-beacon.service" "a failed first deploy left its unit installed"
lack "$binary" "a failed first deploy left its binary"
lack "$work/opt/mahbot-beacon.service" "a failed first deploy left its unit copy"
lack "$work/state/active" "a failed first deploy left the service running"

sandbox
touch "$work/state/active" "$work/state/restart_fails" "$work/state/stop_fails"
deploy --unit-file "$work/unit" --binary "$work/good" > "$work/out" 2>&1 &&
  fail "a first deploy that could not stop the service was accepted"
grep -q 'could not be stopped' "$work/out" || fail "a stop that failed was not named"
have "$binary" "a deploy that could not stop the service removed the binary anyway"
have "$work/etc/mahbot-beacon.service" "a deploy that could not stop the service removed the unit anyway"
have "$work/state/active" "a stop that failed still marked the service stopped"

installed
cp "$binary" "$work/before"
touch "$work/state/restart_fails"
deploy --unit-file "$work/unit" --binary "$work/good2" > "$work/out" 2>&1 &&
  fail "a redeploy whose service will not restart was accepted"
grep -q 'needs a person' "$work/out" || fail "a failed restart did not say a person is needed"
lack "$work/state/active" "a failed restart left the service marked running"
cmp -s "$work/good2" "$binary" || fail "a failed restart did not leave the binary that can read the key installed"
have "$previous" "a deploy that gave up left no rollback target"
grep -q 'cannot read the current key file' "$work/out" ||
  fail "a previous binary that could not prove the identity was not named"

installed
cp "$binary" "$work/before"
touch "$work/state/restart_fails" "$work/state/stop_fails"
deploy --unit-file "$work/unit" --binary "$work/good2" > "$work/out" 2>&1 &&
  fail "a redeploy that could neither restart nor stop was accepted"
grep -q 'the unit could not be stopped' "$work/out" ||
  fail "a failed stop during a give-up was not named"
cmp -s "$work/good2" "$binary" || fail "a give-up that could not stop left the previous binary in place"
have "$work/state/active" "a stop that failed still marked the service stopped"

sandbox
deploy --unit-file "$work/unit" --binary "$work/good" > /dev/null 2>&1
deploy --rollback > "$work/out" 2>&1 && fail "--rollback with nothing to roll back to was accepted"
grep -q 'no previous binary' "$work/out" || fail "an empty rollback target was not named"
have "$binary" "a refused rollback removed the binary"
have "$work/etc/mahbot-beacon.service" "a refused rollback removed the unit"

installed
touch "$work/state/silent"
deploy --rollback > "$work/out" 2>&1 && fail "a rollback to a silent binary was accepted"
grep -q 'needs a person' "$work/out" || fail "a rollback that did not come back did not say a person is needed"
lack "$work/state/active" "a rollback that gave up left the service running"
have "$previous" "a rollback that gave up spent its target"
lack "$work/opt/bin/mahbot-beacon-server.rollback" "a rollback that gave up left its saved copy behind"
grep -q 'cannot read the current key file' "$work/out" ||
  fail "a rollback whose previous binary did not come up was not named"

installed
cp "$binary" "$work/before"
touch "$work/state/journal_lost"
deploy --unit-file "$work/unit" --binary "$work/good2" > "$work/out" 2>&1 &&
  fail "a deploy whose journal went unreadable was accepted"
grep -q 'the journal of mahbot-beacon could not be read' "$work/out" ||
  fail "a journal that could not be read after the restart was not named"
cmp -s "$work/good2" "$binary" || fail "a deploy that could not verify did not leave the new binary in place"
have "$previous" "a deploy that could not verify spent its rollback target"
lack "$work/state/active" "a deploy that could not verify left the service running"

# A journal that cannot be positioned stops the deploy before it touches anything.
installed
cp "$binary" "$work/before"
touch "$work/state/cursor_fails"
deploy --unit-file "$work/unit" --binary "$work/good" > "$work/out" 2>&1 &&
  fail "a deploy that could not read the journal's position was accepted"
grep -q 'no journal position could be read' "$work/out" || fail "an unreadable journal position was not named"
cmp -s "$work/before" "$binary" || fail "a deploy that could not verify replaced the binary"
have "$work/state/active" "a deploy that could not verify stopped the service"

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

installed
cp "$binary" "$work/before"
touch "$work/state/silent"
deploy --unit-file "$work/unit" --binary "$work/good2" > "$work/out" 2>&1 &&
  fail "a service that never answers was accepted"
grep -q 'did not prove it came back' "$work/out" || fail "a silent service was reported as something else"
cmp -s "$work/good2" "$binary" || fail "a silent beacon did not leave the new binary in place"
have "$previous" "a silent beacon left no rollback target"
lack "$work/state/active" "a deploy that gave up left the service running"
grep -q 'cannot read the current key file' "$work/out" ||
  fail "a silent rollback did not name the unreadable key"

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

sandbox
touch "$work/state/show_fails"
deploy --unit-file "$work/unit" --binary "$work/good" > "$work/out" 2>&1 &&
  fail "a deploy that could not read the unit's load state was accepted"
grep -q 'could not say whether' "$work/out" || fail "an unreadable load state was not named"
lack "$work/etc/mahbot-beacon.service" "a deploy that could not judge the unit left it installed"

sandbox
touch "$work/state/install_fails"
deploy --unit-file "$work/unit" --binary "$work/good" > "$work/out" 2>&1 &&
  fail "a unit that could not be installed was accepted"
grep -q 'could not be written as' "$work/out" || fail "a failed unit install was not named"
lack "$work/etc/mahbot-beacon.service" "a unit that could not be installed was left installed"
lack "$work/opt/mahbot-beacon.service" "a failed unit install left its unit copy"
lack "$binary" "a deploy that installed no unit installed its binary anyway"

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

installed
cp "$binary" "$work/before"
touch "$work/state/journal_unreadable"
deploy --unit-file "$work/unit" --binary "$work/good2" > "$work/out" 2>&1 &&
  fail "a deploy that could not read the journal was accepted"
grep -q 'could not be read for its identity line' "$work/out" ||
  fail "an unreadable journal was not named"
cmp -s "$work/before" "$binary" || fail "a deploy that could not read the journal replaced the binary"
have "$work/state/active" "a deploy that could not read the journal disturbed the service"

installed
deploy --unit-file "$work/unit" --binary "$work/good2" > "$work/out" 2>&1 ||
  fail "the deploy of the second binary failed: $(cat "$work/out")"
touch "$work/state/journal_unreadable"
deploy --rollback > "$work/out" 2>&1 && fail "a rollback with an unreadable journal was accepted"
cmp -s "$work/good2" "$binary" ||
  fail "a rollback with an unreadable journal did not leave the binary that can read the key"
have "$previous" "a rollback that could not verify spent its target"
lack "$work/state/active" "a rollback that could not verify left the service running"
grep -q 'could not be verified' "$work/out" || fail "a rollback with an unreadable journal did not name it"
grep -q 'proves the beacon answers' "$work/out" &&
  fail "a rollback with an unreadable journal claimed a proof it did not make"

installed
deploy --unit-file "$work/unit" --binary "$work/good2" > "$work/out" 2>&1 ||
  fail "the deploy of the second binary failed: $(cat "$work/out")"
touch "$work/state/copy_fails"
deploy --rollback > "$work/out" 2>&1 && fail "a rollback whose binary copy failed was accepted"
grep -q 'the previous binary could not be put back' "$work/out" ||
  fail "a failed rollback copy was not named"
cmp -s "$work/good2" "$binary" || fail "a failed rollback copy changed the binary"
have "$previous" "a failed rollback copy spent its target"
lack "$work/state/active" "a failed rollback copy left the service running"
grep -q 'the beacon is stopped' "$work/out" || fail "a failed rollback copy did not say the beacon is stopped"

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
  fail "a deploy that came up as somebody else with an empty journal was accepted"
cmp -s "$work/before" "$binary" || fail "a refused deploy disturbed the binary"
lack "$previous" "a rolled-back deploy kept a spent target"

installed
rm -f "$document"
: > "$work/state/journal"
deploy --rollback > "$work/out" 2>&1 || fail "--rollback with an empty journal failed: $(cat "$work/out")"
grep -q 'proves the beacon answers' "$work/out" ||
  fail "--rollback did not say what an empty journal leaves it proving"
lack "$document" "a rollback with no document wrote one"

# A changed unit is installed and the one it replaced is kept; a failed deploy puts that one back.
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

# The rollback is not judged against the address of the unit it has just replaced.
installed
sed 's/--listen [^ ]*/--listen 192.0.2.10:5000/' "$work/unit" > "$work/unit-other"
cp "$binary" "$work/before"
deploy_on 192.0.2.10:5000 --unit-file "$work/unit-other" --binary "$work/bad" > "$work/out" 2>&1 &&
  fail "a deploy that changed the address and came up as somebody else was accepted"
cmp -s "$work/before" "$binary" || fail "a failed address change did not put the previous binary back"
cmp -s "$work/unit" "$work/etc/mahbot-beacon.service" ||
  fail "a failed address change did not put the previous unit back"
have "$work/state/active" "a failed address change stopped the service"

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

sandbox
sed 's/--listen [^ ]*/--listen 0.0.0.0:4433/' "$work/unit" > "$work/unit-wild"
deploy --unit-file "$work/unit-wild" --binary "$work/good" > "$work/out" 2>&1 &&
  fail "a unit that binds the wildcard was accepted"
grep -q 'binds the wildcard' "$work/out" || fail "a wildcard listen address was not named"
lack "$binary" "a refused deploy installed its binary"

for bad in 999.1.1.1:4433 178.62.30.96:0 beacon.example:4433; do
  sandbox
  sed "s/--listen [^ ]*/--listen $bad/" "$work/unit" > "$work/unit-bad"
  deploy --unit-file "$work/unit-bad" --binary "$work/good" > "$work/out" 2>&1 &&
    fail "$bad: a unit with an address a client cannot dial was accepted"
  lack "$binary" "$bad: a refused deploy installed its binary"
done

sandbox
touch "$work/state/bad_identity"
deploy --unit-file "$work/unit" --binary "$work/good" > "$work/out" 2>&1 &&
  fail "an identity that is not sixty-four lowercase hex was accepted"
grep -q 'sixty-four lowercase hexadecimal' "$work/out" ||
  fail "an identity of the wrong shape was not named"
lack "$document" "a deploy with an identity of the wrong shape wrote a document"

sandbox
touch "$work/state/bad_address"
deploy --unit-file "$work/unit" --binary "$work/good" > "$work/out" 2>&1 &&
  fail "a beacon listening on another address was accepted"
grep -q 'listening on 203.0.113.9:4433, and the unit starts it on 178.62.30.96:4433' "$work/out" ||
  fail "a beacon on another address was not named"
lack "$document" "a deploy whose beacon bound another address wrote a document"

installed
cp "$document" "$work/before-doc"
printf 'stale\n' > "$document.next"
touch "$work/state/document_fails"
deploy --unit-file "$work/unit" --binary "$work/good2" > "$work/out" 2>&1 &&
  fail "a deploy whose document write failed was accepted"
grep -q 'could not be written' "$work/out" || fail "a failed document write was not named"
cmp -s "$work/before-doc" "$document" || fail "a failed document write changed the document"
lack "$document.next" "a failed document write left a half-written file"
have "$work/state/active" "a failed document write on the same identity stopped the beacon"

for path in "$work/opt" "$work/opt/bin"; do
  sandbox
  chmod 500 "$path"
  deploy --unit-file "$work/unit" --binary "$work/good" > "$work/out" 2>&1 &&
    fail "$path: a directory the account cannot write in was accepted"
  grep -q 'is not writable' "$work/out" || fail "$path: an unwritable directory was not named"
  lack "$binary" "$path: a refused deploy installed its binary"
done

sandbox
echo restart > "$work/state/sudo_denies"
deploy --unit-file "$work/unit" --binary "$work/good" > "$work/out" 2>&1 &&
  fail "a sudo rule that cannot restart the service was accepted"
grep -q 'systemctl restart' "$work/out" || fail "the missing sudo command was not named"
lack "$binary" "a deploy with an incomplete sudo rule installed its binary anyway"

sandbox
touch "$work/state/no_journal"
deploy --unit-file "$work/unit" --binary "$work/good" > "$work/out" 2>&1 &&
  fail "an account that cannot read the journal was accepted"
grep -q 'systemd-journal' "$work/out" || fail "the missing journal group was not named"
lack "$binary" "a refused deploy installed its binary"

# A deliberate identity change accepts a new fingerprint, verifies it and publishes the new document.
sandbox
deploy --unit-file "$work/unit" --binary "$work/oldkey" > "$work/out" 2>&1 ||
  fail "the first deploy before a deliberate identity change failed: $(cat "$work/out")"
printf '{"address":"%s","fingerprint":"%s"}\n' "$address" "$other" > "$work/expected-other"
cp "$document" "$work/before-doc"
touch "$work/state/new_identity" "$work/state/old_binary_cannot_read_key"
deploy --unit-file "$work/unit" --binary "$work/good2" --accept-new-identity > "$work/out" 2>&1 ||
  fail "a deliberate identity change failed: $(cat "$work/out")"
cmp -s "$work/expected-other" "$document" ||
  fail "a deliberate identity change did not publish the new fingerprint: $(cat "$document")"
grep -q 'identity changed from' "$work/out" || fail "a deliberate identity change did not say the identity changed"
have "$work/state/active" "a deliberate identity change left the service stopped"
have "$previous" "a deliberate identity change kept no rollback target"
have "$binary" "a deliberate identity change left no binary"
cmp -s "$work/good2" "$binary" || fail "a deliberate identity change did not install the new binary"
cp "$document" "$work/before-doc"

# A manual rollback to a binary that cannot read the key leaves the key-reading binary installed.
deploy --rollback > "$work/out" 2>&1 && fail "a rollback to a binary that cannot read the key was accepted"
cmp -s "$work/good2" "$binary" || fail "a rollback that cannot read the key left the old binary installed"
cmp -s "$work/before-doc" "$document" || fail "a rollback that cannot read the key changed the document"
have "$previous" "a rollback that cannot read the key spent its target"
lack "$work/state/active" "a rollback that cannot read the key left the service running"
grep -q 'cannot read the current key file' "$work/out" ||
  fail "a rollback to a binary that cannot read the key was not named"

# After the deliberate change the published identity is the baseline an ordinary deploy checks.
deploy --unit-file "$work/unit" --binary "$work/good2" > "$work/out" 2>&1 ||
  fail "a redeploy after a deliberate identity change failed: $(cat "$work/out")"
cmp -s "$work/before-doc" "$document" || fail "a redeploy after a deliberate change changed the document"

# A manual rollback cannot be combined with the statement.
deploy --rollback --accept-new-identity > "$work/out" 2>&1 &&
  fail "--rollback accepted --accept-new-identity"
grep -q 'cannot be combined with --rollback' "$work/out" ||
  fail "a rollback combined with the statement was not named"

# A deliberate deploy that fails another check does not roll back and leaves the document as it was.
sandbox
deploy --unit-file "$work/unit" --binary "$work/oldkey" > "$work/out" 2>&1 ||
  fail "the first deploy before a failed deliberate change failed: $(cat "$work/out")"
cp "$document" "$work/before-doc"
touch "$work/state/new_identity" "$work/state/bad_address"
deploy --unit-file "$work/unit" --binary "$work/good2" --accept-new-identity > "$work/out" 2>&1 &&
  fail "a deliberate deploy with a wrong address was accepted"
cmp -s "$work/before-doc" "$document" || fail "a failed deliberate deploy changed the document"
cmp -s "$work/good2" "$binary" || fail "a failed deliberate deploy did not keep the new binary installed"
have "$previous" "a failed deliberate deploy left no rollback target"
lack "$work/state/active" "a failed deliberate deploy left the service running"
grep -q 'a deliberate deploy does not roll back' "$work/out" ||
  fail "a failed deliberate deploy did not say it does not roll back"

# A deliberate deploy whose document cannot be written stops the beacon instead of running on a new identity.
sandbox
deploy --unit-file "$work/unit" --binary "$work/oldkey" > "$work/out" 2>&1 ||
  fail "the first deploy before a document failure failed: $(cat "$work/out")"
cp "$document" "$work/before-doc"
touch "$work/state/new_identity" "$work/state/document_fails"
deploy --unit-file "$work/unit" --binary "$work/good2" --accept-new-identity > "$work/out" 2>&1 &&
  fail "a deliberate deploy whose document could not be written was accepted"
cmp -s "$work/before-doc" "$document" || fail "a failed deliberate document write changed the document"
cmp -s "$work/good2" "$binary" || fail "a failed deliberate document write removed the new binary"
lack "$work/state/active" "a failed deliberate document write left the beacon running on a new identity"
grep -q 'could not be written' "$work/out" || fail "a failed deliberate document write was not named"

# An unexpected fingerprint change whose previous binary cannot read the key leaves a recoverable host.
sandbox
deploy --unit-file "$work/unit" --binary "$work/oldkey" > "$work/out" 2>&1 ||
  fail "the first deploy before a key-format failure failed: $(cat "$work/out")"
cp "$document" "$work/before-doc"
touch "$work/state/new_identity" "$work/state/old_binary_cannot_read_key"
deploy --unit-file "$work/unit" --binary "$work/good2" > "$work/out" 2>&1 &&
  fail "an unexpected identity change after a key-format change was accepted"
cmp -s "$work/before-doc" "$document" || fail "a key-format failure changed the document"
cmp -s "$work/good2" "$binary" || fail "a key-format failure did not leave the binary that can read the key"
have "$previous" "a key-format failure spent its rollback target"
lack "$work/state/active" "a key-format failure left the service running"
grep -q 'cannot read the current key file' "$work/out" ||
  fail "a key-format failure did not name the previous binary's inability to read the key"
grep -q 'accept-new-identity is the way forward' "$work/out" ||
  fail "a key-format failure did not name the way forward"

# A failed deploy leaves the published document as the baseline, not the new line in the journal.
cp "$document" "$work/before-doc"
deploy --unit-file "$work/unit" --binary "$work/good2" > "$work/out" 2>&1 &&
  fail "an ordinary deploy accepted the fingerprint a failed deploy left in the journal"
cmp -s "$work/before-doc" "$document" || fail "a refused deploy changed the document after a failure"
grep -q 'the published identity is' "$work/out" ||
  fail "a refused deploy did not compare against the published document"

# A missing published document is not a licence to use the journal as the baseline.
sandbox
deploy --unit-file "$work/unit" --binary "$work/good" > "$work/out" 2>&1 ||
  fail "the first deploy before a missing document failed: $(cat "$work/out")"
cp "$binary" "$work/before"
rm -f "$document"
deploy --unit-file "$work/unit" --binary "$work/good2" > "$work/out" 2>&1 &&
  fail "an ordinary deploy with no published document was accepted"
grep -q 'is missing while' "$work/out" || fail "a missing published document was not named"
cmp -s "$work/before" "$binary" || fail "a deploy with no published document disturbed the binary"
lack "$previous" "a deploy with no published document kept a rollback target"
have "$work/state/active" "a deploy with no published document disturbed the service"

# A rollback whose saved copy cannot be made stops the beacon rather than leaving the new identity running.
installed
deploy --unit-file "$work/unit" --binary "$work/good2" > "$work/out" 2>&1 ||
  fail "the deploy before a saved-copy failure failed: $(cat "$work/out")"
touch "$work/state/saved_copy_fails"
deploy --rollback > "$work/out" 2>&1 && fail "a rollback whose saved copy failed was accepted"
grep -q 'the running binary could not be copied to' "$work/out" ||
  fail "a failed saved copy was not named"
cmp -s "$work/good2" "$binary" || fail "a failed saved copy changed the binary"
have "$previous" "a failed saved copy spent its target"
lack "$work/state/active" "a failed saved copy left the service running"
grep -q 'the beacon is stopped' "$work/out" || fail "a failed saved copy did not say the beacon is stopped"
lack "$work/opt/bin/mahbot-beacon-server.rollback" "a failed saved copy left its file behind"

# A rollback that cannot restore the saved binary keeps that copy rather than deleting it.
installed
deploy --unit-file "$work/unit" --binary "$work/good2" > "$work/out" 2>&1 ||
  fail "the deploy before a saved-restore failure failed: $(cat "$work/out")"
touch "$work/state/silent" "$work/state/saved_restore_fails"
deploy --rollback > "$work/out" 2>&1 && fail "a rollback whose saved restore failed was accepted"
grep -q 'is kept at' "$work/out" || fail "a kept saved binary was not named"
have "$work/opt/bin/mahbot-beacon-server.rollback" "a failed saved restore deleted the only key-reading binary"
cmp -s "$work/good2" "$work/opt/bin/mahbot-beacon-server.rollback" ||
  fail "the kept saved binary is not the one that can read the key"
cmp -s "$work/good" "$binary" || fail "a failed saved restore did not leave the previous binary installed"
lack "$work/state/active" "a failed saved restore left the service running"
grep -q 'previous binary is left at' "$work/out" ||
  fail "a failed saved restore did not say where the previous binary is"

printf 'the deploy paths checked above held\n'
