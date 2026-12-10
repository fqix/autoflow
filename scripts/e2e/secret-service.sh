#!/usr/bin/env bash
# Secret Service (gnome-keyring), QR import and systemd unit checks. Run inside
# dbus-run-session as root in a throwaway container (see run.sh).
set -u
ok=0; bad=0
check() { local name=$1; shift; if "$@"; then echo "  ✅ $name"; ok=$((ok+1)); else echo "  ❌ $name"; bad=$((bad+1)); fi; }

HOME=$(mktemp -d); export HOME; cd "$HOME" || exit 1
# Headless keyring: make "login" the default collection, then create and unlock it.
mkdir -p ~/.local/share/keyrings && printf login > ~/.local/share/keyrings/default
XDG_RUNTIME_DIR=$(mktemp -d); export XDG_RUNTIME_DIR; chmod 700 "$XDG_RUNTIME_DIR"
printf 'testpw' | gnome-keyring-daemon --unlock --replace --components=secrets >/dev/null 2>&1; sleep 1
if printf probe | secret-tool store --label probe service probe && secret-tool clear service probe; then
	echo "  ✅ Secret Service is writable"
else
	echo "  ❌ Secret Service is not writable; nothing else can be tested"; exit 1
fi
S=JBSWY3DPEHPK3PXP # public demo seed
uri() { local u="otpauth://totp/$1?"; echo "${u}secret=$S&$2"; }

echo "--- secret-tool behaviour this code relies on"
secret-tool lookup service nope >/tmp/o 2>/tmp/e; echo "  lookup, no match: rc=$? stdout=$(wc -c </tmp/o)B stderr=$(cat /tmp/e)"
secret-tool search --all service nope >/tmp/o 2>/tmp/e; echo "  search, no match: rc=$? stdout=$(wc -c </tmp/o)B stderr=$(cat /tmp/e)"

echo "--- otp"
check "empty list hint" sh -c 'autoflow otp list | grep -q "no OTP accounts yet"'
qrencode -o q.png "$(uri Demo:alice 'issuer=Demo&digits=8')"
check "add from a QR image" sh -c 'autoflow otp add demo --qr q.png >out 2>&1; sed "s/^/    /" out; grep -q "saved demo" out'
check "adding again needs --force" sh -c '! autoflow otp add demo --qr q.png 2>&1 | grep -q saved'
check "--force replaces" sh -c 'autoflow otp add demo --qr q.png --force | grep -q "saved demo"'
check "bare seed from a pipe" sh -c "printf %s $S | autoflow otp add raw --issuer X --account y | grep -q 'saved raw'"
check "list shows parameters only" sh -c "autoflow otp list > l; sed 's/^/    /' l; tr -s ' ' < l > l1; grep -q '| demo | Demo | alice | SHA1 | 8 | 30s |' l1 && grep -q '| raw | X | y |' l1 && ! grep -q $S l"
check "list --json" sh -c '[ "$(autoflow otp list --json | grep -c "\"name\"")" = 2 ]'
check "code has 8 digits" sh -c 'c=$(autoflow otp code demo 2>/dev/null); [ ${#c} = 8 ]'
check "--force with changed parameters" sh -c "printf %s $S | autoflow otp add demo --force --issuer Other --account z --digits 6 >/dev/null && autoflow otp list | tr -s ' ' | grep -q '| demo | Other | z | SHA1 | 6 |'"
check "one item left after the change" sh -c '[ "$(secret-tool search --all service autoflow-otp account demo 2>&1 >/dev/null | grep -c "^attribute.account = demo")" = 1 ]'
check "--keychain is refused on Linux" sh -c '! autoflow otp list --keychain /x 2>/dev/null'
check "rm needs --yes" sh -c '! autoflow otp rm raw 2>/dev/null'
check "rm --yes" sh -c 'autoflow otp rm raw --yes | grep -q "deleted OTP account raw" && ! autoflow otp code raw 2>/dev/null'
check "clipboard without a desktop names the tools" sh -c 'autoflow otp add c --qr clipboard 2>&1 | grep -q "wl-paste"'
check "screen without tools names them" sh -c 'autoflow otp add c --qr screen 2>&1 | grep -q "grim+slurp"'

echo "--- secrets: keychain source through secret-tool, otp source"
printf 'pw12' | secret-tool store --label vpn service vpn-test
mkdir -p cfg; cat > cfg/a.yaml <<'Y'
version: 1
secrets:
  vpn: {keychain: {service: vpn-test}}
  mfa: {otp: {name: demo}}
  gone: {keychain: {service: no-such}}
flows:
  hello:
    desc: always succeeds
    check: {run: [sh, -c, "test -f done"]}
    steps:
      - name: say
        run: [sh, -c, "echo hi && touch done"]
keep:
  - flow: hello
    interval: 5m
Y
check "keychain source, length 4" sh -c 'autoflow secrets check -c cfg vpn | grep -q "length 4"'
check "otp source, length 6" sh -c 'autoflow secrets check -c cfg mfa | grep -q "length 6"'
check "missing item reports not found" sh -c 'autoflow secrets check -c cfg gone | grep -qi "not found"'
check "run a flow" sh -c 'autoflow run -c cfg hello >/dev/null 2>&1'

echo "--- service (systemd user unit)"
autoflow service print -c cfg > unit
check "unit content" sh -c 'grep -q "^ExecStart=\"/usr/local/bin/autoflow\" \"keep\"" unit && grep -q "Restart=on-failure" unit'
check "install writes the XDG path" sh -c 'autoflow service install -c cfg >/dev/null; test -f ~/.config/systemd/user/autoflow-keep.service'
check "repeated install is up to date" sh -c 'autoflow service install -c cfg | grep -q "already up to date"'
check "launchd alias" sh -c 'autoflow launchd print -c cfg | grep -q "^\[Service\]"'
if command -v systemd-analyze >/dev/null; then
	check "systemd-analyze verify" sh -c '! systemd-analyze verify ~/.config/systemd/user/autoflow-keep.service 2>&1 | grep -qiE "unknown|invalid|bad|failed to parse"'
else
	echo "  ⏩ no systemd-analyze; unit syntax not verified"
fi
check "uninstall" sh -c 'autoflow service uninstall >/dev/null; ! test -f ~/.config/systemd/user/autoflow-keep.service'
check "keep --once and status" sh -c 'autoflow keep -c cfg --once --state st/keep.json >/dev/null 2>&1; autoflow status --state st/keep.json | grep -q hello'

echo "📊 secret service: ${ok} passed / ${bad} failed"
[ $bad = 0 ]
