#!/usr/bin/env bash
# Real OpenSSH: a bastion that asks for a password and a TOTP code (reused codes rejected)
# in front of a key-only target, reached with `ProxyCommand autoflow proxy`. Runs as root
# in a throwaway container (see run.sh): it creates users alice and carol and starts two sshd.
# carol's password and TOTP seed live in a KeePass database that autoflow creates and
# KeePassXC reads and changes too; she has her own login rate limit at the bastion.
set -u
ok=0; bad=0
check() {
	local name=$1 t0
	t0=$(date +%s); shift
	if "$@"; then echo "  ✅ $name  $(( $(date +%s) - t0 ))s"; ok=$((ok+1)); else echo "  ❌ $name  $(( $(date +%s) - t0 ))s"; bad=$((bad+1)); fi
}
SEED=JBSWY3DPEHPK3PXP # public demo seed
SEED_CAROL=MFRGGZDFMZTWQ2LK # another one, for carol
W=$(mktemp -d); cd "$W" || exit 1

# --- servers
id alice >/dev/null 2>&1 || useradd -m -s /bin/bash alice
echo 'alice:bastion-pw' | chpasswd
printf '%s\n" RATE_LIMIT 10 30\n" WINDOW_SIZE 1\n" DISALLOW_REUSE\n" TOTP_AUTH\n' $SEED > /home/alice/.google_authenticator
chown alice: /home/alice/.google_authenticator; chmod 400 /home/alice/.google_authenticator
id carol >/dev/null 2>&1 || useradd -m -s /bin/bash carol
echo 'carol:carol-pw' | chpasswd
printf '%s\n" RATE_LIMIT 10 30\n" WINDOW_SIZE 1\n" DISALLOW_REUSE\n" TOTP_AUTH\n' $SEED_CAROL > /home/carol/.google_authenticator
chown carol: /home/carol/.google_authenticator; chmod 400 /home/carol/.google_authenticator
cp /etc/pam.d/sshd /etc/pam.d/sshd-bastion; echo 'auth required pam_google_authenticator.so' >> /etc/pam.d/sshd-bastion
mkdir -p /run/sshd; ssh-keygen -A >/dev/null
ssh-keygen -q -t ed25519 -N '' -f "$W/key"
install -d -o alice -m 700 /home/alice/.ssh; install -o alice -m 600 "$W/key.pub" /home/alice/.ssh/authorized_keys
install -d -o carol -m 700 /home/carol/.ssh; install -o carol -m 600 "$W/key.pub" /home/carol/.ssh/authorized_keys
cat > "$W/bastion.conf" <<C
Port 2222
ListenAddress 127.0.0.1
UsePAM yes
PAMServiceName sshd-bastion
KbdInteractiveAuthentication yes
PasswordAuthentication no
PubkeyAuthentication no
AuthenticationMethods keyboard-interactive
AllowTcpForwarding yes
PidFile $W/bastion.pid
C
cat > "$W/target.conf" <<C
Port 2223
ListenAddress 127.0.0.1
UsePAM no
PasswordAuthentication no
KbdInteractiveAuthentication no
AuthenticationMethods publickey
Subsystem sftp internal-sftp
PidFile $W/target.pid
C
/usr/sbin/sshd -f "$W/bastion.conf" -E "$W/bastion.log" && /usr/sbin/sshd -f "$W/target.conf" -E "$W/target.log" || { echo "  ❌ sshd did not start"; exit 1; }
sleep 1

# --- client
cat > "$W/ssh_config" <<C
Host bastion bastion-cm
  HostName 127.0.0.1
  Port 2222
  User alice
  StrictHostKeyChecking no
  UserKnownHostsFile /dev/null
  LogLevel ERROR
Host bastion-cm
  ControlMaster auto
  ControlPath $W/cm-%r@%h:%p
  ControlPersist 60
Host target target-cm
  HostName 127.0.0.1
  Port 2223
  User alice
  IdentityFile $W/key
  IdentitiesOnly yes
  BatchMode yes
  StrictHostKeyChecking no
  UserKnownHostsFile /dev/null
  LogLevel ERROR
Host target
  ProxyCommand autoflow proxy jump -c $W/af.yaml --state-dir $W/state -p via=bastion -p target=%h:%p
Host bastion-kp
  HostName 127.0.0.1
  Port 2222
  User carol
  StrictHostKeyChecking no
  UserKnownHostsFile /dev/null
  LogLevel ERROR
Host target-kp
  HostName 127.0.0.1
  Port 2223
  User carol
  IdentityFile $W/key
  IdentitiesOnly yes
  BatchMode yes
  StrictHostKeyChecking no
  UserKnownHostsFile /dev/null
  LogLevel ERROR
  ProxyCommand autoflow proxy jumpkp -c $W/af-keepass.yaml --state-dir $W/state -p target=%h:%p
Host target-cm
  ProxyCommand autoflow proxy jump -c $W/af.yaml --state-dir $W/state -p via=bastion-cm -p target=%h:%p
C
cat > "$W/af.yaml" <<C
version: 1
secrets:
  bastion_pw:   {env: BASTION_PW}
  bastion_seed: {env: BASTION_SEED}
  bastion_otp:  {totp: {seed: bastion_seed}}
flows:
  jump:
    desc: reach a host behind the bastion (ssh ProxyCommand)
    params:
      via: {allow: [bastion, bastion-cm], default: bastion}
      target: {required: true}
    steps:
      - name: tunnel
        timeout: 60s
        interact:
          run: [ssh, -F, $W/ssh_config, "{{.params.via}}", -W, "{{.params.target}}"]
          answers:
            - {expect: '(?i)password:\s*$', send: bastion_pw}
            - {expect: '(?i)verification code:\s*$', send: bastion_otp}
          fail: ['Permission denied']
          echo: false
          proxy: true
C
export BASTION_PW=bastion-pw BASTION_SEED=$SEED
S="ssh -F $W/ssh_config"

check "lint" autoflow lint -c "$W/af.yaml"
check "ssh without any prompt (BatchMode)" sh -c "$S target 'echo hello-from-\$(id -un)' | grep -q '^hello-from-alice'"
head -c 20000000 /dev/urandom > "$W/big"
check "scp 20 MB both ways, unchanged" sh -c "scp -q -F $W/ssh_config $W/big target:/tmp/big && scp -q -F $W/ssh_config target:/tmp/big $W/big.back && cmp $W/big $W/big.back"
check "3 parallel connections (login lock + cross-process OTP ledger)" sh -c "
	for i in 1 2 3; do ($S target 'echo par-ok' > $W/par\$i 2>&1 &); done
	sleep 1; while pgrep -f '^autoflow proxy jump' >/dev/null; do sleep 1; done; sleep 1
	[ \"\$(cat $W/par1 $W/par2 $W/par3 | grep -c par-ok)\" = 3 ] || { cat $W/par1 $W/par2 $W/par3; false; }"
check "ControlMaster: the second connection needs no login" sh -c "
	$S target-cm 'echo cm1' | grep -q cm1 && t0=\$(date +%s) && $S target-cm 'echo cm2' | grep -q cm2 && [ \$(( \$(date +%s) - t0 )) -lt 5 ]"
check "-v logs on stderr only; stdout stays the clean stream" sh -c "
	$S -o ProxyCommand='autoflow proxy jump -v -c $W/af.yaml --state-dir $W/state -p target=%h:%p' target 'echo v-ok' 2>$W/verr | grep -q v-ok &&
	grep -q 'answered secret bastion_otp' $W/verr && ! grep -q -e bastion-pw -e $SEED $W/verr"
check "wrong OTP fails with a reason and no retry" sh -c "
	BASTION_SEED=GEZDGNBVGY3TQOJQ $S target true 2>$W/errw; rc=\$?
	[ \$rc != 0 ] && grep -q '❌ autoflow proxy jump' $W/errw && [ \$(grep -c 'answered secret bastion_otp' $W/errw) = 1 ] || { cat $W/errw; false; }"
check "the ledger holds hashes only" sh -c "! grep -q $SEED $W/state/otp-ledger.json && ls -l $W/state/otp-ledger.json | grep -q '^-rw-------'"

# --- carol: the password and the TOTP seed in a KeePass database that autoflow creates and
# writes, with the passphrase from keepass.key. KeePassXC (keepassxc-cli) reads what autoflow
# wrote and changes the file, and autoflow reads a database that KeePassXC made.
export KP_PASS=e2e-keepass-pass
kpcfg() { # $1: file, $2: extra top-level lines
	cat > "$1" <<C
version: 1
secrets:
  kp_pw:   {keepass: {entry: bastion/carol}}
  kp_otp:  {keepass: {entry: bastion/carol, otp: true}}
  kp_user: {keepass: {entry: bastion/carol, field: UserName}}
  kp_key:  {env: KP_PASS}
$2
flows:
  jumpkp:
    desc: reach a host behind the bastion as carol, with her credentials in KeePass
    params:
      target: {required: true}
    steps:
      - name: tunnel
        timeout: 60s
        interact:
          run: [ssh, -F, $W/ssh_config, bastion-kp, -W, "{{.params.target}}"]
          answers:
            - {expect: '(?i)password:\s*$', send: kp_pw}
            - {expect: '(?i)verification code:\s*$', send: kp_otp}
          fail: ['Permission denied']
          echo: false
          proxy: true
C
}
KP=$W/keepass/secrets.kdbx
kpcfg "$W/af-keepass.yaml" "keepass: {file: $KP, key: kp_key}"
kpcfg "$W/af-keepass-nokey.yaml" "keepass: {file: $KP}"
kx() { echo "$KP_PASS" | keepassxc-cli "$1" -q "${@:2}"; } # keepassxc-cli <command> <args>, passphrase on stdin
check "keepass: autoflow creates the database and writes carol's password and otpauth link" sh -c "
	autoflow keepass init -c $W/af-keepass.yaml >$W/kp-setup.log 2>&1 &&
	printf 'carol-pw\n' | autoflow keepass set bastion/carol -c $W/af-keepass.yaml >>$W/kp-setup.log 2>&1 &&
	printf 'otpauth://totp/Bastion:carol?secret=$SEED_CAROL&issuer=Bastion\n' | autoflow keepass set bastion/carol --field otp --force -c $W/af-keepass.yaml >>$W/kp-setup.log 2>&1 &&
	[ \"\$(autoflow keepass ls -c $W/af-keepass.yaml)\" = bastion/carol ] &&
	! grep -q -e carol-pw -e $SEED_CAROL -e $KP_PASS $KP && ls -l $KP | grep -q '^-rw-------' || { cat $W/kp-setup.log; false; }"
check "keepass: KeePassXC reads what autoflow wrote: password, TOTP code, Argon2d" bash -c "
	$(declare -f kx)
	[ \"\$(kx show $KP bastion/carol -s -a Password)\" = carol-pw ] &&
	kx show $KP bastion/carol -t | grep -Eq '^[0-9]{6}\$' &&
	kx db-info $KP | grep -q 'KDF: Argon2d'"
check "keepass: autoflow reads the file after KeePassXC changed it (a field, a new entry)" bash -c "
	$(declare -f kx)
	printf '%s\n' \"\$KP_PASS\" | keepassxc-cli edit -q -u carol $KP bastion/carol &&
	printf '%s\n%s\n' \"\$KP_PASS\" other-pw | keepassxc-cli add -q -p $KP bastion/other &&
	autoflow secrets check kp_user kp_pw -c $W/af-keepass.yaml | grep -q 'kp_user.*length 5' &&
	[ \"\$(autoflow keepass ls -c $W/af-keepass.yaml | tr '\n' ' ')\" = 'bastion/carol bastion/other ' ]"
check "keepass: autoflow reads a database that KeePassXC created" bash -c "
	cat > $W/seed.xml <<'X'
<KeePassFile><Root><Group><Name>Root</Name><Group><Name>work</Name>
<Entry><String><Key>Title</Key><Value>vpn</Value></String><String><Key>Password</Key><Value ProtectInMemory=\"True\">kx-made-pw</Value></String></Entry>
</Group></Group></Root></KeePassFile>
X
	printf '%s\n%s\n' \"\$KP_PASS\" \"\$KP_PASS\" | keepassxc-cli import -q -p $W/seed.xml $W/kx.kdbx &&
	printf 'version: 1\nsecrets:\n  k: {env: KP_PASS}\n  v: {keepass: {entry: work/vpn}}\nkeepass: {file: $W/kx.kdbx, key: k}\n' > $W/af-kx.yaml &&
	autoflow secrets check v -c $W/af-kx.yaml | grep -q 'v.*length 10'"
check "keepass: no passphrase and no terminal, nothing is sent, the error names keepass.key" sh -c "
	ssh -F $W/ssh_config -o ProxyCommand='autoflow proxy jumpkp -c $W/af-keepass-nokey.yaml --state-dir $W/state -p target=%h:%p' target-kp true </dev/null 2>$W/kperr; rc=\$?
	[ \$rc != 0 ] && grep -q 'keepass.key' $W/kperr && ! grep -q 'answered secret' $W/kperr || { cat $W/kperr; false; }"
check "keepass: a wrong passphrase stops before the login" sh -c "
	KP_PASS=wrong $S target-kp true 2>$W/kpwrong; rc=\$?
	[ \$rc != 0 ] && grep -q 'wrong passphrase' $W/kpwrong && ! grep -q 'answered secret' $W/kpwrong || { cat $W/kpwrong; false; }"
check "keepass: ssh through the bastion with both from KeePass; -v on stderr only" sh -c "
	$S -o ProxyCommand='autoflow proxy jumpkp -v -c $W/af-keepass.yaml --state-dir $W/state -p target=%h:%p' target-kp 'echo kp-ok' 2>$W/kpverr | grep -q '^kp-ok\$' &&
	grep -q 'answered secret kp_otp' $W/kpverr && ! grep -q -e carol-pw -e $SEED_CAROL -e $KP_PASS $W/kpverr || { cat $W/kpverr; false; }"
check "keepass: 2 parallel connections, a fresh code for each" sh -c "
	for i in 1 2; do ($S target-kp 'echo kpar-ok' > $W/kpar\$i 2>&1 &); done
	sleep 1; while pgrep -f '^autoflow proxy jumpkp' >/dev/null; do sleep 1; done; sleep 1
	[ \"\$(cat $W/kpar1 $W/kpar2 | grep -c kpar-ok)\" = 2 ] || { cat $W/kpar1 $W/kpar2; false; }"
unset KP_PASS

ssh -F "$W/ssh_config" -O exit bastion-cm 2>/dev/null
kill "$(cat "$W/bastion.pid")" "$(cat "$W/target.pid")" 2>/dev/null
echo "📊 proxycommand: ${ok} passed / ${bad} failed"
[ $bad = 0 ]
