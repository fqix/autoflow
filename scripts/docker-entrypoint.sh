#!/bin/sh
# Entry point of the container image (see the Dockerfile).
#
# Without a keyring password this only runs autoflow. With AUTOFLOW_KEYRING_PASSWORD, or
# AUTOFLOW_KEYRING_PASSWORD_FILE naming a file that holds it, a session bus and
# gnome-keyring are started first and the keyring is unlocked with that password (created
# with it when there is none yet), so that `keychain` and `otp` sources and `autoflow otp`
# work as they do on a Linux desktop. The keyring lives in ~/.local/share/keyrings: mount
# a volume there to keep it.
#
# autoflow replaces this shell, so it still gets the container's signals and terminal.
set -eu

die() {
	echo "autoflow-entrypoint: $*" >&2
	exit 2
}

# Whether gnome-keyring has taken its name on the bus. This asks the bus, not the service:
# a call to the service before the name is taken makes the bus start a second daemon.
up() {
	dbus-send --session --print-reply=literal --dest=org.freedesktop.DBus \
		/org/freedesktop/DBus org.freedesktop.DBus.NameHasOwner \
		string:org.freedesktop.secrets 2>/dev/null | awk '{print $NF}'
}

# The Locked property of the default collection: "false" once the keyring is usable.
locked() {
	dbus-send --session --print-reply=literal --dest=org.freedesktop.secrets \
		/org/freedesktop/secrets/aliases/default org.freedesktop.DBus.Properties.Get \
		string:org.freedesktop.Secret.Collection string:Locked 2>/dev/null | awk '{print $NF}'
}

pw=${AUTOFLOW_KEYRING_PASSWORD:-}
if [ -n "${AUTOFLOW_KEYRING_PASSWORD_FILE:-}" ]; then
	[ -z "$pw" ] || die "set AUTOFLOW_KEYRING_PASSWORD or AUTOFLOW_KEYRING_PASSWORD_FILE, not both"
	pw=$(cat "$AUTOFLOW_KEYRING_PASSWORD_FILE") || die "cannot read AUTOFLOW_KEYRING_PASSWORD_FILE"
	[ -n "$pw" ] || die "AUTOFLOW_KEYRING_PASSWORD_FILE is empty"
fi
# Nothing autoflow starts needs the password.
unset AUTOFLOW_KEYRING_PASSWORD AUTOFLOW_KEYRING_PASSWORD_FILE

if [ -n "$pw" ]; then
	DBUS_SESSION_BUS_ADDRESS=$(dbus-daemon --session --fork --print-address) ||
		die "cannot start the session bus"
	export DBUS_SESSION_BUS_ADDRESS
	# printf is a shell builtin: the password is not on any command line.
	printf '%s' "$pw" | gnome-keyring-daemon --unlock --components=secrets >/dev/null 2>&1 ||
		die "cannot start gnome-keyring"
	pw=
	n=0
	until [ "$(up)" = true ]; do
		n=$((n + 1))
		[ "$n" -le 100 ] || die "gnome-keyring did not come up"
		sleep 0.1
	done
	n=0
	until [ "$(locked)" = false ]; do
		n=$((n + 1))
		[ "$n" -le 20 ] || die "the keyring did not unlock: wrong password for the keyring in ~/.local/share/keyrings?"
		sleep 0.1
	done
fi

exec autoflow "$@"
