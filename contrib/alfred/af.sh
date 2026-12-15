#!/bin/bash
# Helper of the autoflow Alfred workflow. Alfred runs it from the workflow's folder:
#
#   af.sh flows                 Script Filter JSON: flows
#   af.sh otp | pass [query]    Script Filter JSON: OTP accounts, logins with a password, filtered
#                               by the words of the query; "add <name> ..." lists ways to add one
#   af.sh run|check|force <flow>
#                               autoflow run / check / run --force
#   af.sh otp-code <name>       copy the current code of an OTP account (the next one when the
#                               current one has less than MIN_LEFT seconds left)
#   af.sh password <name>       copy a stored password
#   af.sh otp-add-screen|otp-add-clipboard|otp-add-type <name>
#                               add an OTP account from a QR code on the screen, a QR image on the
#                               clipboard, or a link or seed typed in a dialog
#   af.sh pw-add|pw-gen <name>  store a password typed twice in a dialog, or a generated one
#                               (copied); the user name and URL come in $af_user and $af_url
#   af.sh otp-rm|pw-rm <name>   delete an OTP account or a password, after a dialog confirms it
#
# The actions tell how they went in a notification that this script posts (osascript, so macOS
# shows it as Script Editor's): Alfred's own Post Notification does not reach Notification
# Center on every macOS.
#
# A secret goes from autoflow's stdout to the pasteboard through a pipe: never into a shell
# variable, an argument or the log. The pasteboard entry is marked concealed and transient
# (nspasteboard.org), so clipboard histories such as Alfred's skip it, and it is cleared after
# CLEAR_SECONDS unless something else was copied meanwhile. A secret typed in a dialog is held in
# a shell variable until it is written to autoflow's stdin; it is never an argument either.
set -uo pipefail
exec </dev/null

# Alfred does not read the shell profile: add the usual install directories, for autoflow and
# for the commands that flows run (ssh, tsh, socat, ...).
PATH="$HOME/.local/bin:$HOME/go/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"
LOG="$HOME/Library/Logs/autoflow-alfred.log"
CLEAR_SECONDS=30
MIN_LEFT=5

# copy: stdin (one trailing newline dropped) to the pasteboard, prints its changeCount; prints
# nothing for empty input. clear <changeCount>: empties the pasteboard if it is unchanged.
CLIP='ObjC.import("AppKit");
function run(argv) {
  const pb = $.NSPasteboard.generalPasteboard;
  if (argv[0] === "clear") {
    if (Number(pb.changeCount) === Number(argv[1])) pb.clearContents;
    return "";
  }
  const data = $.NSFileHandle.fileHandleWithStandardInput.readDataToEndOfFile;
  const s = (ObjC.unwrap($.NSString.alloc.initWithDataEncoding(data, $.NSUTF8StringEncoding)) || "").replace(/\r?\n$/, "");
  if (s === "") return "";
  pb.clearContents;
  pb.setStringForType($(s), $.NSPasteboardTypeString);
  pb.setStringForType($(""), "org.nspasteboard.ConcealedType");
  pb.setStringForType($(""), "org.nspasteboard.TransientType");
  return String(pb.changeCount);
}'

# secret <prompt>: a dialog with a hidden answer, which it prints. confirm <prompt> <button>:
# succeeds when <button> is clicked. Both exit 1 when the dialog is cancelled.
DIALOG='ObjC.import("stdlib");
function run(argv) {
  const app = Application.currentApplication();
  app.includeStandardAdditions = true;
  app.activate();
  try {
    if (argv[0] === "confirm") {
      app.displayDialog(argv[1], {withTitle: "autoflow", withIcon: "caution",
        buttons: ["Cancel", argv[2]], defaultButton: "Cancel", cancelButton: "Cancel"});
      return "";
    }
    return app.displayDialog(argv[1], {withTitle: "autoflow", defaultAnswer: "", hiddenAnswer: true,
      buttons: ["Cancel", "OK"], defaultButton: "OK", cancelButton: "Cancel"}).textReturned;
  } catch (e) {
    $.exit(1);
  }
}'

ask() {
	osascript -l JavaScript -e "$DIALOG" "$@" 2>/dev/null
}

# A notification: the first line of the text is its title, the rest its message.
notify() { # <text>
	local title=${1%%$'\n'*} body=""
	[[ $1 == *$'\n'* ]] && body=${1#*$'\n'}
	osascript -l JavaScript -e 'function run(a) {
  const app = Application.currentApplication();
  app.includeStandardAdditions = true;
  app.displayNotification(a[1], {withTitle: "autoflow", subtitle: a[0]});
  return "";
}' "$title" "$body" >/dev/null 2>&1
}

# One Script Filter item that cannot be actioned; Tab puts its autocomplete after the keyword.
message() { # <title> <subtitle> [icon] [autocomplete]
	jq -n --arg t "$1" --arg s "$2" --arg icon "${3:-icon.png}" --arg ac "${4:-}" \
		'{items: [{title: $t, subtitle: $s, valid: false, icon: {path: $icon}}
			+ (if $ac == "" then {} else {autocomplete: $ac} end)]}'
}

# A file without terminal escapes, carriage returns and empty lines.
clean() {
	sed -e "s/$(printf '\033')\[[0-9;?]*[[:alpha:]]//g" -e 's/\r//g' "$1" | grep -v '^[[:space:]]*$'
}

last_line() {
	clean "$1" | tail -n 1
}

need_autoflow() {
	command -v autoflow >/dev/null && return 0
	message "autoflow not found" "Install it, or add its folder to PATH in this workflow's environment variables"
	exit 0
}

flows() {
	need_autoflow
	local out err checked
	# cobra's completion protocol: "name<TAB>description" lines, then ":<directive>".
	out=$(autoflow __complete run '' 2>/dev/null | grep -v '^:')
	# The flows that have a check: "autoflow list" marks their lines "[has check]".
	checked=$(autoflow list 2>/dev/null | awk '/\[has check\]$/ {print $1}' | jq -R -s -c 'split("\n") | map(select(. != ""))')
	if [ -z "$out" ]; then
		err=$(mktemp -t autoflow-alfred)
		if autoflow lint >"$err" 2>&1; then
			message "No flows in the config" "Add some to ${AUTOFLOW_CONFIG:-~/.config/autoflow}, then try again"
		else
			message "The config has errors" "$(clean "$err" | grep '^❌' | tail -n 1)"
		fi
		rm -f "$err"
		return
	fi
	printf '%s\n' "$out" | jq -R -s --argjson checked "${checked:-[]}" '{items: [split("\n")[] | select(. != "") | split("\t")
		| (.[0] as $f | $checked | index($f) != null) as $has
		| {uid: .[0], title: .[0], arg: .[0], autocomplete: .[0],
		   subtitle: ([.[1] // "", if $has then "⏎ run  ⌘ only check  ⌥ ignore the check" else "⏎ run" end]
		     | map(select(. != "")) | join("    ")),
		   match: (.[0] + " " + (.[1] // "")), icon: {path: "icons/autoflow.png"},
		   variables: {af_action: "run"},
		   mods: {
		     cmd: (if $has then {arg: .[0], subtitle: ("Only check: autoflow check " + .[0]), variables: {af_action: "check"}}
		           else {valid: false, subtitle: "This flow has no check"} end),
		     alt: (if $has then {arg: .[0], subtitle: ("Ignore the check: autoflow run --force " + .[0]), variables: {af_action: "force"}}
		           else {valid: false, subtitle: "This flow has no check"} end)}}]}'
}

# The JSON of "autoflow otp list --json" or "autoflow pass list --json"; on failure prints a
# Script Filter item that says why, and fails. Callers run it in $(...) and print what it gave
# when it fails.
list_json() { # <icon> <autoflow args...>
	local icon=$1 out err
	shift
	err=$(mktemp -t autoflow-alfred)
	if ! out=$(autoflow "$@" 2>"$err"); then
		local why
		why=$(last_line "$err" | sed 's/^❌ *//')
		message "${why:-autoflow $* failed}" "autoflow $* failed; run it in a terminal for details" "$icon"
		rm -f "$err"
		return 1
	fi
	rm -f "$err"
	printf '%s' "$out"
}

# Script Filter items: those whose .match contains every word of the query (case ignored), then
# "Add…"; with nothing stored, or nothing matching, one item that says so.
list_items() { # <query> <icon> <add hint> <title when empty> <subtitle when empty>  (items on stdin)
	jq --arg q "$1" --arg icon "$2" --arg hint "$3" --arg empty "$4" --arg emptysub "$5" '
		($q | ascii_downcase | split(" ") | map(select(. != ""))) as $words
		| [.[] | select((.match | ascii_downcase) as $h | all($words[]; . as $w | $h | contains($w)))] as $hits
		| {item: {valid: false, autocomplete: "add ", icon: {path: $icon}}} as $c
		| {items: (if length == 0 then [$c.item + {title: $empty, subtitle: $emptysub}]
			elif ($hits | length) == 0 then [$c.item + {title: ("Nothing matches “" + $q + "”"), subtitle: $hint}]
			else $hits + [$c.item + {title: "Add…", subtitle: $hint}] end)}'
}

valid_name() {
	[[ $1 =~ ^[A-Za-z][A-Za-z0-9_.-]*$ ]]
}

# Script Filter for "add <name> ...": a hint until the name is usable, then one item per way of
# adding, given as [action, title, subtitle] rows in which NAME and EXTRA are replaced.
add_items() { # <name> <names taken, as a JSON array> <kind> <icon> <hint> <rows> [user] [url] [extra]
	local name=$1 taken=$2 kind=$3 icon=$4 hint=$5 rows=$6
	if [ -z "$name" ]; then
		message "$hint" "Type a name: a letter, then letters, digits, '.', '_' or '-'" "$icon"
	elif ! valid_name "$name"; then
		message "Invalid name: $name" "Start with a letter; then letters, digits, '.', '_' or '-'" "$icon"
	elif printf '%s' "$taken" | jq -e --arg n "$name" 'index($n) != null' >/dev/null; then
		message "$name already has $kind" "Pick another name, or delete it first (select it, then ⌃ Enter)" "$icon"
	else
		jq -n --arg name "$name" --arg icon "$icon" --arg user "${7:-}" --arg url "${8:-}" --arg extra "${9:-}" --argjson rows "$rows" '
			{items: [$rows[] | map(gsub("NAME"; $name) | gsub("EXTRA"; $extra)) | {title: .[1], subtitle: .[2], arg: $name,
				icon: {path: $icon}, variables: {af_action: .[0], af_user: $user, af_url: $url}}]}'
	fi
}

otp_items() { # [query]
	local query=${1:-} list name
	need_autoflow
	if ! list=$(list_json icons/otp.png otp list --json); then
		printf '%s\n' "$list"
		return
	fi
	if [[ $query =~ ^add($|[[:space:]]) ]]; then
		read -r _ name _ <<<"$query"
		add_items "${name:-}" "$(printf '%s' "$list" | jq -c 'map(.name)')" "an OTP account" icons/otp.png "otp add <name>" '[
			["otp-add-screen", "Add NAME: QR code on the screen", "Then drag over the QR code (Esc cancels)"],
			["otp-add-clipboard", "Add NAME: QR image on the clipboard", "Copy the QR image first, e.g. with ⌃⇧⌘4"],
			["otp-add-type", "Add NAME: type the link or seed", "Paste an otpauth:// link or a Base32 seed into a dialog"]]'
		return
	fi
	printf '%s' "$list" | jq '[.[] | {uid: .name, title: .name, arg: .name, autocomplete: .name, icon: {path: "icons/otp.png"},
		match: ([.name, .issuer, .account] | map(select(. != null)) | join(" ")),
		subtitle: ([.issuer, .account, "⏎ copy the code  ⌃ delete"] | map(select(. != null and . != "")) | join("    ")),
		variables: {af_action: "otp-code"},
		mods: {ctrl: {arg: .name, subtitle: ("Delete " + .name + " (asks first; cannot be undone)"), variables: {af_action: "otp-rm"}}}}]' |
		list_items "$query" icons/otp.png "otp add <name>: from a QR code or a seed" \
			"No OTP accounts yet" "otp add <name> adds one: from a QR code on the screen or the clipboard, or a seed"
}

pass_items() { # [query]
	local query=${1:-} list name user url extra
	need_autoflow
	if ! list=$(list_json icons/pw.png pass list --json); then
		printf '%s\n' "$list"
		return
	fi
	if [[ $query =~ ^add($|[[:space:]]) ]]; then
		read -r _ name user url _ <<<"$query"
		if [ -n "${user:-}" ]; then
			extra="user ${user}, URL ${url:--}"
		else
			extra="a user name and a URL may follow the name"
		fi
		add_items "${name:-}" "$(printf '%s' "$list" | jq -c 'map(select(.password) | .name)')" "a password" icons/pw.png \
			"pw add <name> [user] [URL]" '[
			["pw-add", "Add NAME: type the password", "In a dialog, twice; EXTRA"],
			["pw-gen", "Add NAME: generate a password", "24 characters, copied to the clipboard; EXTRA"]]' \
			"${user:-}" "${url:-}" "$extra"
		return
	fi
	printf '%s' "$list" | jq '[.[] | select(.password) | {uid: .name, title: .name, arg: .name, autocomplete: .name, icon: {path: "icons/pw.png"},
		match: ([.name, .user, .url] | map(select(. != null)) | join(" ")),
		subtitle: ([.user, .url, "⏎ copy  ⌃ delete"] | map(select(. != null and . != "")) | join("    ")),
		variables: {af_action: "password"},
		mods: {ctrl: {arg: .name, subtitle: ("Delete the password of " + .name + " (asks first; cannot be undone)"), variables: {af_action: "pw-rm"}}}}]' |
		list_items "$query" icons/pw.png "pw add <name> [user] [URL]: type or generate one" \
			"No stored passwords" "pw add <name> stores one. Passwords kept in KeePass (keepass sources) are not listed here"
}

# Runs autoflow and prints the text of the notification: the result, the time and the last line
# of output (on failure the last ❌ line). All output goes to the log.
run_cmd() { # <label> <autoflow args...>
	local label=$1 out code start=$SECONDS secs detail why
	shift
	out=$(mktemp -t autoflow-alfred)
	# Everything goes to the file: a process the flow leaves running (an ssh master, socat)
	# must not hold Alfred's pipe open.
	autoflow "$@" >"$out" 2>&1
	code=$?
	secs=$((SECONDS - start))
	{
		printf '=== %s autoflow %s: exit %d after %ds\n' "$(date '+%F %T')" "$*" "$code" "$secs"
		cat "$out"
	} >>"$LOG"
	detail=$(last_line "$out")
	if [ "$code" -ne 0 ]; then
		detail=$(clean "$out" | grep '^❌' | tail -n 1)
		[ -n "$detail" ] || detail=$(last_line "$out")
	fi
	rm -f "$out"
	if [ "$code" -eq 0 ]; then
		printf '✅ %s %ds\n%s\n' "$label" "$secs" "$detail"
		return
	fi
	case $code in
	2) why="usage or config error; autoflow lint checks the config" ;;
	3) why="a prompt came back: was the answer rejected?" ;;
	4) why="a fail pattern matched" ;;
	124) why="timed out" ;;
	*) why="failed" ;;
	esac
	[ "$1" = check ] && [ "$code" -eq 1 ] && why="not satisfied; ⏎ on the flow runs it"
	printf '❌ %s exit %d (%s)\n%s\nLog: %s\n' "$label" "$code" "$why" "$detail" "$LOG"
}

copy_secret() { # <label> <autoflow args...>
	local label=$1 err cc
	shift
	err=$(mktemp -t autoflow-alfred)
	if ! cc=$(autoflow "$@" 2>"$err" | osascript -l JavaScript -e "$CLIP" copy) || [ -z "$cc" ]; then
		# A failure with ✅ last on stderr is the pasteboard's: autoflow did its part (pass gen
		# has stored the password, which pw <name> copies).
		case $(last_line "$err") in
		✅*) printf '❌ %s: the clipboard could not be written\n%s\n' "$label" "$(last_line "$err")" ;;
		*) printf '❌ %s\n%s\n' "$label" "$(last_line "$err")" ;;
		esac
		rm -f "$err"
		return
	fi
	# "otp code" says on stderr how long the code stays valid.
	printf '✅ %s copied, cleared in %ds\n%s\n' "$label" "$CLEAR_SECONDS" "$(last_line "$err")"
	rm -f "$err"
	(
		sleep "$CLEAR_SECONDS"
		osascript -l JavaScript -e "$CLIP" clear "$cc"
	) </dev/null >/dev/null 2>&1 &
}

# --user / --url of pass add and pass gen, from the variables Alfred sets.
login_flags() {
	[ -z "${af_user:-}" ] || printf -- '--user\n%s\n' "$af_user"
	[ -z "${af_url:-}" ] || printf -- '--url\n%s\n' "$af_url"
}

otp_add_typed() { # <name>
	local seed
	if ! seed=$(ask secret "otpauth:// link or Base32 seed of the new OTP account $1") || [ -z "$seed" ]; then
		printf '⏩ add %s cancelled\n' "$1"
		return
	fi
	printf '%s\n' "$seed" | run_cmd "add $1" otp add "$1"
}

pw_add() { # <name>
	local pw again flags=()
	if ! pw=$(ask secret "Password of $1") || [ -z "$pw" ] || ! again=$(ask secret "Password of $1, again"); then
		printf '⏩ add %s cancelled\n' "$1"
		return
	fi
	if [ "$pw" != "$again" ]; then
		printf '❌ add %s\nthe two passwords differ\n' "$1"
		return
	fi
	while IFS= read -r f; do flags+=("$f"); done < <(login_flags)
	printf '%s\n' "$pw" | run_cmd "add $1" pass add "$1" ${flags[@]+"${flags[@]}"}
}

# Copies the code of an OTP account; when the current one is about to expire, waits for the next.
otp_code() { # <name>
	local left
	left=$(autoflow otp code "$1" 2>&1 >/dev/null | sed -n 's/^(\([0-9]*\)s left)$/\1/p')
	if [ -n "$left" ] && [ "$left" -lt "$MIN_LEFT" ]; then
		notify "⏳ Waiting ${left}s for the next code of $1"
		sleep "$left"
	fi
	copy_secret "OTP code of $1" otp code "$1"
}

pw_gen() { # <name>
	local flags=()
	while IFS= read -r f; do flags+=("$f"); done < <(login_flags)
	copy_secret "New password of $1" pass gen "$1" ${flags[@]+"${flags[@]}"}
}

remove() { # <prompt> <name> <autoflow args...>
	local prompt=$1 name=$2
	shift 2
	if ! ask confirm "$prompt" Delete >/dev/null; then
		printf '⏩ delete %s cancelled\n' "$name"
		return
	fi
	run_cmd "delete $name" "$@" --yes
}

action() {
	case $1 in
	run)
		notify "⏳ Running $2"
		run_cmd "$2" run "$2"
		;;
	check)
		notify "⏳ Checking $2"
		run_cmd "check $2" check "$2"
		;;
	force)
		notify "⏳ Running $2 (--force)"
		run_cmd "$2 (--force)" run --force "$2"
		;;
	otp-code) otp_code "$2" ;;
	password) copy_secret "Password of $2" pass show "$2" ;;
	otp-add-screen) run_cmd "add $2" otp add "$2" --qr screen ;;
	otp-add-clipboard) run_cmd "add $2" otp add "$2" --qr clipboard ;;
	otp-add-type) otp_add_typed "$2" ;;
	pw-add) pw_add "$2" ;;
	pw-gen) pw_gen "$2" ;;
	otp-rm) remove "Delete the OTP account $2? This cannot be undone." "$2" otp rm "$2" ;;
	pw-rm) remove "Delete the password of $2? The OTP account of the same name stays. This cannot be undone." "$2" pass rm "$2" ;;
	*)
		echo "usage: see the comment at the top of af.sh" >&2
		return 2
		;;
	esac
}

case ${1:-} in
flows) flows ;;
otp) otp_items "${2:-}" ;;
pass) pass_items "${2:-}" ;;
*)
	if ! command -v autoflow >/dev/null; then
		notify "❌ autoflow not found"$'\n'"Install it, or add its folder to PATH in this workflow's environment variables"
		exit 1
	fi
	note=$(action "$@") || exit
	[ -z "$note" ] || notify "$note"
	;;
esac
