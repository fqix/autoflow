package main

import (
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/fqix/autoflow/internal/config"
)

// Shell completion. `autoflow completion <shell>` prints a small script; the script calls
// the hidden `autoflow __complete <words...>` with the command line as the shell split it,
// up to the cursor (the command word included, the last word being the one under the
// cursor), and shows what it prints:
//
//	line 1      how to use the rest: words, nospace (no space after the word) or files
//	other lines candidate<TAB>description
//
// All decisions live here, so the three scripts stay tiny and behave the same.
//
// The completer reads the config with config.Load only, without lint: it only looks up
// names, and it has to keep working while the config is being edited. Nothing below may
// rely on what lint guarantees.

const (
	compWords   = "words"
	compNoSpace = "nospace"
	compFiles   = "files"
)

// cand is one completion candidate.
type cand struct{ value, desc string }

var compCommands = []cand{
	{"list", "list flows, parameters and inventory groups"},
	{"lint", "validate the config"},
	{"check", "run only a flow's check"},
	{"run", "run a flow"},
	{"secrets", "verify secret sources"},
	{"proxy", "run as an ssh ProxyCommand"},
	{"browser", "install / check the Chromium used by browser steps"},
	{"otp", "manage OTP accounts"},
	{"keep", "keep sessions alive"},
	{"status", "show keep status"},
	{"service", "write / remove the background service for keep"},
	{"completion", "print a shell completion script"},
	{"version", "print the version"},
	{"help", "show usage"},
}

// compSubcommands are the fixed first arguments of commands that have them.
var compSubcommands = map[string][]cand{
	"secrets":    {{"check", "verify each secret source"}},
	"service":    {{"print", "print the service definition"}, {"install", "write the service definition"}, {"uninstall", "remove the service definition"}},
	"launchd":    {{"print", "print the service definition"}, {"install", "write the service definition"}, {"uninstall", "remove the service definition"}},
	"otp":        {{"add", "add an account"}, {"list", "list accounts"}, {"code", "print the current code"}, {"rm", "delete an account"}, {"import", "import every account in QR codes"}, {"import-cotp", "import accounts from cotp"}},
	"browser":    {{"install", "download the Playwright driver and Chromium"}, {"status", "check that the browser starts"}},
	"completion": {{"bash", ""}, {"zsh", ""}, {"fish", ""}},
}

// compFlag describes an option; value marks options that take an argument.
type compFlag struct {
	desc  string
	value bool
}

var compFlags = map[string]compFlag{
	"c":            {"config file or directory", true},
	"p":            {"flow parameter key=value", true},
	"dry-run":      {"show the plan only", false},
	"force":        {"ignore the check / replace an existing entry", false},
	"targets":      {"batch targets: groups or values, comma-separated", true},
	"target-param": {"parameter that receives each target", true},
	"parallel":     {"batch concurrency", true},
	"fail-fast":    {"start no new targets after a failure", false},
	"json":         {"print JSON", false},
	"once":         {"run one pass and exit", false},
	"reset":        {"clear disabled states", false},
	"test-notify":  {"run the notify command with a test event", false},
	"state":        {"keep state file", true},
	"keychain":     {"macOS keychain file", true},
	"yes":          {"confirm the deletion", false},
	"codes":        {"also show each account's current code", false},
	"qr":           {"QR code image path, clipboard or screen", true},
	"issuer":       {"issuer", true},
	"account":      {"account name", true},
	"algorithm":    {"SHA1, SHA256 or SHA512", true},
	"digits":       {"number of digits", true},
	"period":       {"period in seconds", true},
	"cotp-master":  {"secret store service holding the cotp master password", true},
	"v":            {"print progress on stderr", false},
	"with-deps":    {"also install Chromium's system libraries", false},
}

// compCommandFlags lists the options each command uses, in the order they are offered.
var compCommandFlags = map[string][]string{
	"list":    {"c"},
	"lint":    {"c"},
	"secrets": {"c"},
	"check":   {"p", "targets", "target-param", "parallel", "fail-fast", "json", "c"},
	"run":     {"p", "dry-run", "force", "targets", "target-param", "parallel", "fail-fast", "json", "c"},
	"proxy":   {"p", "v", "dry-run", "state", "c"},
	"keep":    {"once", "reset", "test-notify", "state", "c"},
	"status":  {"json", "state"},
	"service": {"force", "state", "c"},
	"launchd": {"force", "state", "c"},
	"otp":     {"codes", "json", "qr", "issuer", "account", "algorithm", "digits", "period", "force", "yes", "dry-run", "keychain", "cotp-master"},
	"browser": {"with-deps"},
}

// cmdComplete prints completions for the given words (see the protocol above). It never
// fails loudly: a broken config or an unknown command just produces no candidates.
func cmdComplete(words []string, stdout io.Writer) int {
	mode, cands := complete(words, config.Load)
	fmt.Fprintln(stdout, mode)
	clean := strings.NewReplacer("\t", " ", "\n", " ", "\r", " ")
	for _, c := range cands {
		if c.desc == "" {
			fmt.Fprintln(stdout, c.value)
		} else {
			fmt.Fprintf(stdout, "%s\t%s\n", c.value, clean.Replace(c.desc))
		}
	}
	return exitOK
}

// assignRe matches a NAME=value word in front of the command.
var assignRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)

// complete returns the candidates for the last of line, already filtered by what was typed.
// line is the command line up to the cursor: optional NAME=value words (some shells hand
// them over, some do not), the command word, then its arguments.
func complete(line []string, load func(string) (*config.Config, error)) (string, []cand) {
	cfgPath := config.DefaultPath()
	for len(line) > 1 && assignRe.MatchString(line[0]) {
		if v, ok := strings.CutPrefix(line[0], "AUTOFLOW_CONFIG="); ok && v != "" {
			cfgPath = expandHome(v) // AUTOFLOW_CONFIG=x autoflow run <TAB>
		}
		line = line[1:]
	}
	words := []string{""}
	if len(line) > 1 {
		words = line[1:] // without the command word
	}
	cur := words[len(words)-1]
	if len(words) == 1 {
		return compWords, filterCands(compCommands, cur)
	}
	cmd := words[0]

	// Walk the finished words: which options were given, and which positional comes next.
	var positional []string
	given := map[string][]string{} // option name -> values ("" for switches)
	pending := ""                  // a value-taking option that is waiting for cur as its value
	prev := words[1 : len(words)-1]
	for i := 0; i < len(prev); i++ {
		w := prev[i]
		if len(w) < 2 || w[0] != '-' {
			positional = append(positional, w)
			continue
		}
		name, val, inline := strings.Cut(strings.TrimLeft(w, "-"), "=")
		switch {
		case inline || !compFlags[name].value:
			given[name] = append(given[name], val)
		case i+1 < len(prev):
			i++
			given[name] = append(given[name], prev[i])
		default:
			pending = name
		}
	}

	if v := given["c"]; len(v) > 0 {
		cfgPath = expandHome(v[len(v)-1])
	}
	var cfg *config.Config
	loadCfg := func() *config.Config {
		if cfg == nil {
			c, err := load(cfgPath)
			if err != nil {
				c = &config.Config{}
			}
			cfg = c
		}
		return cfg
	}
	// The flow being run, when it is already on the command line and exists.
	flowOf := func() *config.Flow {
		if (cmd != "run" && cmd != "check" && cmd != "proxy") || len(positional) == 0 {
			return nil
		}
		return loadCfg().Flows[positional[0]]
	}

	if pending != "" {
		switch pending {
		case "c", "state", "keychain", "qr":
			return compFiles, nil
		case "p":
			return completeParam(loadCfg(), flowOf(), given["p"], cur)
		case "targets":
			return compWords, completeTargets(loadCfg(), flowOf(), given["target-param"], cur)
		case "target-param":
			if f := flowOf(); f != nil {
				return compWords, filterCands(paramCands(f, ""), cur)
			}
		case "algorithm":
			return compWords, filterCands([]cand{{"SHA1", ""}, {"SHA256", ""}, {"SHA512", ""}}, cur)
		}
		return compWords, nil
	}

	if strings.HasPrefix(cur, "-") {
		var out []cand
		for _, name := range compCommandFlags[cmd] {
			if _, used := given[name]; used && name != "p" {
				continue
			}
			long := "--" + name
			if len(name) == 1 {
				long = "-" + name
			}
			switch {
			case strings.HasPrefix(long, cur):
				out = append(out, cand{long, compFlags[name].desc})
			case strings.HasPrefix("-"+name, cur): // Go's flag package also takes -dry-run
				out = append(out, cand{"-" + name, compFlags[name].desc})
			}
		}
		return compWords, out
	}

	switch cmd {
	case "run", "check", "proxy":
		if len(positional) > 0 {
			return compWords, nil
		}
		c := loadCfg()
		var out []cand
		for _, name := range c.FlowNames() {
			f := c.Flows[name]
			// Offer only what the command can run: proxy flows go with proxy, and check needs a check.
			if f == nil || f.HasProxy() != (cmd == "proxy") || (cmd == "check" && f.Check == nil) {
				continue
			}
			out = append(out, cand{name, f.Desc})
		}
		return compWords, filterCands(out, cur)
	case "secrets":
		if len(positional) == 0 {
			return compWords, filterCands(compSubcommands[cmd], cur)
		}
		c := loadCfg()
		names := make([]string, 0, len(c.Secrets))
		for n := range c.Secrets {
			names = append(names, n)
		}
		sort.Strings(names)
		var out []cand
		for _, n := range names {
			if !slices.Contains(positional[1:], n) {
				out = append(out, cand{n, c.Secrets[n].Source()})
			}
		}
		return compWords, filterCands(out, cur)
	default:
		if len(positional) == 0 {
			return compWords, filterCands(compSubcommands[cmd], cur)
		}
	}
	return compWords, nil
}

// completeParam completes the value of -p: "name=" first, then the allowed values of that name.
func completeParam(cfg *config.Config, f *config.Flow, given []string, cur string) (string, []cand) {
	if f == nil {
		return compWords, nil
	}
	name, val, hasValue := strings.Cut(cur, "=")
	if !hasValue {
		var out []cand
		for _, c := range paramCands(f, "=") {
			used := slices.ContainsFunc(given, func(g string) bool { return strings.HasPrefix(g, c.value) })
			if !used {
				out = append(out, c)
			}
		}
		return compNoSpace, filterCands(out, cur)
	}
	p, ok := f.Params[name]
	if !ok {
		return compWords, nil
	}
	var out []cand
	for _, v := range cfg.Allowed(p) {
		if strings.HasPrefix(v, val) {
			out = append(out, cand{name + "=" + v, ""})
		}
	}
	return compWords, out
}

// paramCands lists a flow's parameters, sorted, each with suffix appended.
func paramCands(f *config.Flow, suffix string) []cand {
	names := make([]string, 0, len(f.Params))
	for n := range f.Params {
		names = append(names, n)
	}
	sort.Strings(names)
	out := make([]cand, 0, len(names))
	for _, n := range names {
		out = append(out, cand{n + suffix, f.Params[n].Desc})
	}
	return out
}

// completeTargets completes the last item of a comma-separated --targets list with
// inventory groups and members. When the flow's target parameter has an allow list, only
// its values (and the group it reads them from) are offered.
func completeTargets(cfg *config.Config, f *config.Flow, targetParams []string, cur string) []cand {
	head, item := "", cur
	if i := strings.LastIndexByte(cur, ','); i >= 0 {
		head, item = cur[:i+1], cur[i+1:]
	}
	used := strings.Split(strings.TrimSuffix(head, ","), ",")

	var groups, members []string
	restricted := false
	if f != nil {
		explicit := ""
		if len(targetParams) > 0 {
			explicit = targetParams[len(targetParams)-1]
		}
		if name, err := targetParam(f, explicit); err == nil && f.Params[name].Restricted() {
			p := f.Params[name]
			restricted = true
			members = cfg.Allowed(p)
			if _, ok := cfg.Inventory[p.AllowFrom]; ok {
				groups = []string{p.AllowFrom}
			}
		}
	}
	if !restricted {
		groups = cfg.GroupNames()
		for _, g := range groups {
			members = append(members, cfg.Inventory[g]...)
		}
	}
	var out []cand
	seen := map[string]bool{}
	add := func(v, desc string) {
		if seen[v] || slices.Contains(used, v) || !strings.HasPrefix(v, item) {
			return
		}
		seen[v] = true
		out = append(out, cand{head + v, desc})
	}
	for _, g := range groups {
		add(g, fmt.Sprintf("group of %d", len(cfg.Inventory[g])))
	}
	for _, m := range members {
		add(m, "")
	}
	return out
}

func filterCands(all []cand, prefix string) []cand {
	var out []cand
	for _, c := range all {
		if strings.HasPrefix(c.value, prefix) {
			out = append(out, c)
		}
	}
	return out
}

// expandHome expands a leading ~/ : the shell hands completion the words as typed.
func expandHome(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return home + p[1:]
		}
	}
	return p
}

// cmdCompletion prints the completion script for a shell.
func cmdCompletion(args []string, stdout, stderr io.Writer) int {
	scripts := map[string]string{"bash": bashCompletion, "zsh": zshCompletion, "fish": fishCompletion}
	if len(args) != 1 || scripts[args[0]] == "" {
		fmt.Fprintln(stderr, "❌ usage: autoflow completion bash|zsh|fish")
		return exitUsage
	}
	fmt.Fprint(stdout, scripts[args[0]])
	return exitOK
}

// bashCompletion works with bash 3.2 (macOS) and later. It splits the line itself instead
// of using COMP_WORDS, which breaks words at '=' and ':'; candidates are full words, so the
// part bash already treats as a separate word is cut off before they are handed back.
const bashCompletion = `# bash completion for autoflow
# Load it from ~/.bashrc:  eval "$(autoflow completion bash)"
_autoflow() {
    local line=${COMP_LINE:0:COMP_POINT} cur tail strip mode cand
    local -a words
    read -ra words <<<"$line"
    case $line in *[[:space:]]) words+=("") ;; esac
    cur=${words[${#words[@]}-1]}
    tail=$cur
    case $COMP_WORDBREAKS in *=*) tail=${tail##*=} ;; esac
    case $COMP_WORDBREAKS in *:*) tail=${tail##*:} ;; esac
    strip=${cur%"$tail"}
    COMPREPLY=()
    {
        IFS= read -r mode
        while IFS=$'\t' read -r cand _; do
            [ -n "$cand" ] && COMPREPLY+=("${cand#"$strip"}")
        done
    } < <(autoflow __complete "${words[@]}" 2>/dev/null)
    case $mode in
    files)
        COMPREPLY=()
        if type compopt >/dev/null 2>&1; then
            compopt +o nospace -o default
        else
            local IFS=$'\n'
            COMPREPLY=($(compgen -f -- "$tail"))
        fi
        ;;
    nospace) ;;
    *)
        # Registered with -o nospace (bash 3.2 cannot switch it per call), so add the space here.
        local i
        for i in "${!COMPREPLY[@]}"; do COMPREPLY[$i]="${COMPREPLY[$i]} "; done
        ;;
    esac
}
complete -o nospace -F _autoflow autoflow
`

// zshCompletion can be sourced (after compinit) or saved as _autoflow in a directory on $fpath.
const zshCompletion = `#compdef autoflow
# zsh completion for autoflow
# Load it from ~/.zshrc (after compinit):  source <(autoflow completion zsh)
# or save it once:  autoflow completion zsh > "${fpath[1]}/_autoflow"
_autoflow() {
    local -a lines cands
    local mode line value
    lines=("${(@f)$(autoflow __complete "${(@)words[1,CURRENT-1]}" "$PREFIX" 2>/dev/null)}")
    mode=${lines[1]}
    if [[ $mode == files ]]; then
        _files
        return
    fi
    for line in "${(@)lines[2,-1]}"; do
        [[ -z $line ]] && continue
        value=${line%%$'\t'*}
        if [[ $line == *$'\t'* ]]; then
            cands+=("${value//:/\\:}:${line#*$'\t'}")
        else
            cands+=("${value//:/\\:}")
        fi
    done
    (( ${#cands} )) || return 1
    if [[ $mode == nospace ]]; then
        _describe -t autoflow autoflow cands -S ''
    else
        _describe -t autoflow autoflow cands
    fi
}
if [[ ${funcstack[1]} == _autoflow ]]; then
    _autoflow "$@"
else
    compdef _autoflow autoflow
fi
`

// fishCompletion goes to ~/.config/fish/completions/autoflow.fish.
const fishCompletion = `# fish completion for autoflow
# Save it once:  autoflow completion fish > ~/.config/fish/completions/autoflow.fish
function __autoflow_complete
    set -l cur (commandline -ct)
    set -l tokens (commandline -opc) "$cur"
    set -l out (autoflow __complete $tokens 2>/dev/null)
    if test (count $out) -eq 0
        return
    end
    if test "$out[1]" = files
        __fish_complete_path "$cur"
        return
    end
    if test (count $out) -gt 1
        printf '%s\n' $out[2..-1]
    end
end
complete -c autoflow -f -a '(__autoflow_complete)'
`
