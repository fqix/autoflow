#!/usr/bin/env bash
# Real OpenSSH: a bastion that asks for a password and a TOTP code (reused codes rejected)
# in front of a key-only target, reached with `ProxyCommand autoflow proxy`. Runs as root
# in a throwaway container (see run.sh): it creates user alice and starts two sshd.
set -u
ok=0; bad=0
check() {
	local name=$1 t0
	t0=$(date +%s); shift
	if "$@"; then echo "  ✅ $name  $(( $(date +%s) - t0 ))s"; ok=$((ok+1)); else echo "  ❌ $name  $(( $(date +%s) - t0 ))s"; bad=$((bad+1)); fi
}
SEED=JBSWY3DPEHPK3PXP # public demo seed
W=$(mktemp -d); cd "$W" || exit 1

# --- servers
id alice >/dev/null 2>&1 || useradd -m -s /bin/bash alice
echo 'alice:bastion-pw' | chpasswd
printf '%s\n" RATE_LIMIT 10 30\n" WINDOW_SIZE 1\n" DISALLOW_REUSE\n" TOTP_AUTH\n' $SEED > /home/alice/.google_authenticator
chown alice: /home/alice/.google_authenticator; chmod 400 /home/alice/.google_authenticator
cp /etc/pam.d/sshd /etc/pam.d/sshd-bastion; echo 'auth required pam_google_authenticator.so' >> /etc/pam.d/sshd-bastion
mkdir -p /run/sshd; ssh-keygen -A >/dev/null
ssh-keygen -q -t ed25519 -N '' -f "$W/key"
install -d -o alice -m 700 /home/alice/.ssh; install -o alice -m 600 "$W/key.pub" /home/alice/.ssh/authorized_keys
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
  ProxyCommand autoflow proxy jump -c $W/af.yaml --state $W/state/keep.json -p via=bastion -p target=%h:%p
Host target-cm
  ProxyCommand autoflow proxy jump -c $W/af.yaml --state $W/state/keep.json -p via=bastion-cm -p target=%h:%p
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
	$S -o ProxyCommand='autoflow proxy jump -v -c $W/af.yaml --state $W/state/keep.json -p target=%h:%p' target 'echo v-ok' 2>$W/verr | grep -q v-ok &&
	grep -q 'answered secret bastion_otp' $W/verr && ! grep -q -e bastion-pw -e $SEED $W/verr"
check "wrong OTP fails with a reason and no retry" sh -c "
	BASTION_SEED=GEZDGNBVGY3TQOJQ $S target true 2>$W/errw; rc=\$?
	[ \$rc != 0 ] && grep -q '❌ autoflow proxy jump' $W/errw && [ \$(grep -c 'answered secret bastion_otp' $W/errw) = 1 ] || { cat $W/errw; false; }"
check "the ledger holds hashes only" sh -c "! grep -q $SEED $W/state/otp-ledger.json && ls -l $W/state/otp-ledger.json | grep -q '^-rw-------'"

ssh -F "$W/ssh_config" -O exit bastion-cm 2>/dev/null
kill "$(cat "$W/bastion.pid")" "$(cat "$W/target.pid")" 2>/dev/null
echo "📊 proxycommand: ${ok} passed / ${bad} failed"
[ $bad = 0 ]
