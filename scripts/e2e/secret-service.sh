#!/usr/bin/env bash
# Secret Service (gnome-keyring), QR import and master key checks. Run inside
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
        run: [sh, -c, "echo hi && env > done"]
Y
check "keychain source, length 4" sh -c 'autoflow secrets check -c cfg vpn | grep -q "length 4"'
check "otp source, length 6" sh -c 'autoflow secrets check -c cfg mfa | grep -q "length 6"'
check "missing item reports not found" sh -c 'autoflow secrets check -c cfg gone | grep -qi "not found"'
check "doctor reads the secrets and never fails on a clock it cannot ask" sh -c 'autoflow doctor hello -c cfg > d; sed "s/^/    /" d; grep -q "config is valid" d && autoflow doctor -c cfg | grep -q "the clock"'
check "check --all lists the login as missing" sh -c 'autoflow check --all -c cfg | grep -Eq "hello +\| 🟡 unsatisfied"'
check "exec logs in once, then hands over" sh -c '[ "$(autoflow exec hello -c cfg -- echo done 2>/dev/null)" = done ] && [ -z "$(autoflow exec hello -c cfg -- true 2>&1)" ] && rm done'
check "run a flow" sh -c 'autoflow run -c cfg hello >/dev/null 2>&1'

echo "--- master key"
KEY=$(autoflow otp key new 2>/dev/null); OTHER=$(autoflow otp key new 2>/dev/null)
check "key format" sh -c "printf %s '$KEY' | grep -Eq '^afk1_[A-Za-z0-9_-]{43}\$'"
check "status of a plain store" sh -c 'autoflow otp key status | grep -q "not protected by a master key"'
check "migrate encrypts the accounts" sh -c "AUTOFLOW_OTP_KEY=$KEY autoflow otp key migrate | grep -q 'protected by master key'"
check "the stored value is ciphertext" sh -c "secret-tool lookup service autoflow-otp account demo | grep -q '^autoflow-otp-v1:' && ! secret-tool lookup service autoflow-otp account demo | grep -q $S"
check "one item per account after migrating" sh -c '[ "$(secret-tool search --all service autoflow-otp account demo 2>&1 >/dev/null | grep -c "^attribute.account = demo")" = 1 ]'
check "without the key: exit 2" sh -c 'autoflow otp code demo >/dev/null 2>e; [ $? = 2 ] && grep -q "protected by a master key" e'
check "another key is told apart" sh -c "AUTOFLOW_OTP_KEY=$OTHER autoflow otp code demo 2>&1 | grep -q 'does not match'"
check "code with the key" sh -c "c=\$(AUTOFLOW_OTP_KEY=$KEY autoflow otp code demo 2>/dev/null); [ \${#c} = 6 ]"
check "list with the key hides the key record" sh -c "[ \"\$(AUTOFLOW_OTP_KEY=$KEY autoflow otp list --json | grep -c '\"name\"')\" = 1 ]"
check "flow otp source with the key" sh -c "AUTOFLOW_OTP_KEY=$KEY autoflow secrets check -c cfg mfa | grep -q 'length 6'"
check "flow otp source without the key fails" sh -c '! autoflow secrets check -c cfg mfa >/dev/null 2>&1'
check "key from a private file" sh -c "printf '%s\n' '$KEY' > kf && chmod 600 kf && AUTOFLOW_OTP_KEY_FILE=kf autoflow otp key status | grep -q 'AUTOFLOW_OTP_KEY_FILE provides that key'"
check "a readable key file is refused" sh -c "chmod 644 kf && AUTOFLOW_OTP_KEY_FILE=kf autoflow otp key status 2>&1 | grep -q 'chmod 600'"
check "a step does not inherit the key" sh -c "rm -f done; AUTOFLOW_OTP_KEY=$KEY autoflow run -c cfg hello >/dev/null 2>&1; test -s done && ! grep -q afk1_ done"
check "rotate" sh -c "AUTOFLOW_OTP_KEY=$KEY AUTOFLOW_OTP_KEY_NEW=$OTHER autoflow otp key rotate | grep -q 'now use master key'"
check "the new key works, the old one does not" sh -c "AUTOFLOW_OTP_KEY=$OTHER autoflow otp code demo >/dev/null 2>&1 && ! AUTOFLOW_OTP_KEY=$KEY autoflow otp code demo >/dev/null 2>&1"
# otp_key: the key comes from a secret of the config, and only when the config says so.
printf %s "$OTHER" | secret-tool store --label 'autoflow OTP master key' service autoflow account AUTOFLOW_OTP_KEY
check "not read without otp_key" sh -c 'autoflow otp code demo >/dev/null 2>&1; a=$?; autoflow secrets check -c cfg mfa >/dev/null 2>&1; b=$?; [ $a = 2 ] && [ $b != 0 ]'
cat > cfg/key.yaml <<'Y'
secrets:
  master: {keychain: {service: autoflow, account: AUTOFLOW_OTP_KEY}}
otp_key: master
Y
check "otp_key: no variable needed" sh -c 'c=$(autoflow otp code demo -c cfg 2>/dev/null); [ ${#c} = 6 ]'
check "status names the configured secret" sh -c 'autoflow otp key status -c cfg | grep -q "otp_key (secret master) provides that key"'
check "flow otp source with otp_key" sh -c 'autoflow secrets check -c cfg mfa | grep -q "length 6"'
check "the environment still comes first" sh -c "AUTOFLOW_OTP_KEY=$KEY autoflow otp code demo -c cfg 2>&1 | grep -q 'does not match'"
printf %s "$KEY" | secret-tool store --label 'autoflow OTP master key' service autoflow account AUTOFLOW_OTP_KEY
check "another key from otp_key is refused" sh -c 'autoflow otp code demo -c cfg 2>&1 | grep -q "otp_key (secret master) is another one"'

echo "--- passwords (the store's key is $OTHER by now)"
P='p@ss "w\ord'
check "pass add from a pipe" sh -c "printf '%s\n' '$P' | AUTOFLOW_OTP_KEY=$OTHER autoflow pass add demo --user alice 2>&1 | grep -q 'saved the password of demo'"
check "the stored password is ciphertext" sh -c "secret-tool lookup service autoflow-pass account demo | grep -q '^autoflow-pass-v1:'"
check "pass show" sh -c "[ \"\$(AUTOFLOW_OTP_KEY=$OTHER autoflow pass show demo)\" = '$P' ]"
check "pass show without the key: exit 2" sh -c 'autoflow pass show demo >/dev/null 2>e; [ $? = 2 ] && grep -q "protected by a master key" e'
check "pass list joins the OTP account" sh -c "AUTOFLOW_OTP_KEY=$OTHER autoflow pass list | grep -Eq '^\| demo +\| alice +\| - +\| yes +\| yes +\|'"
check "pass edit keeps one item" sh -c "AUTOFLOW_OTP_KEY=$OTHER autoflow pass edit demo --user bob >/dev/null && [ \"\$(secret-tool search --all service autoflow-pass account demo 2>&1 >/dev/null | grep -c '^attribute.account = demo')\" = 1 ]"
cat > cfg/pass.yaml <<'Y'
secrets:
  demopw: {pass: {name: demo}}
flows:
  who: {steps: [{run: 'echo user={{.pass.demo.user}} > who'}]}
Y
check "flow pass source" sh -c "AUTOFLOW_OTP_KEY=$OTHER autoflow secrets check -c cfg demopw | grep -q 'pass, length 11'"
check "a template reads the user name without the key" sh -c 'rm -f who; autoflow run -c cfg/pass.yaml who >/dev/null 2>&1; grep -qx "user=bob" who'
check "export stays encrypted" sh -c "AUTOFLOW_OTP_KEY=$OTHER autoflow pass export --out exp.json 2>/dev/null && [ \"\$(stat -c %a exp.json)\" = 600 ] && grep -q 'autoflow-pass-v1:' exp.json && ! grep -q $S exp.json"
check "rm, then import brings it back" sh -c "AUTOFLOW_OTP_KEY=$OTHER autoflow pass rm demo --yes >/dev/null && AUTOFLOW_OTP_KEY=$OTHER autoflow pass import exp.json | grep -q 'imported password demo' && [ \"\$(AUTOFLOW_OTP_KEY=$OTHER autoflow pass show demo)\" = '$P' ]"
check "rotate takes the password along" sh -c "AUTOFLOW_OTP_KEY=$OTHER AUTOFLOW_OTP_KEY_NEW=$KEY autoflow otp key rotate | grep -q 're-encrypted password demo' && [ \"\$(AUTOFLOW_OTP_KEY=$KEY autoflow pass show demo)\" = '$P' ]"

echo "📊 secret service: ${ok} passed / ${bad} failed"
[ $bad = 0 ]
