// Package config defines autoflow's YAML configuration and loads and merges it.
//
// The config can be a single file or a directory: all *.yaml / *.yml files in it are merged in
// file-name order, and duplicate var / secret / flow names are errors. KnownFields is on, so typos fail.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Config is the fully merged configuration.
type Config struct {
	Version int               `yaml:"version"`
	Vars    map[string]string `yaml:"vars"`
	Secrets map[string]Secret `yaml:"secrets"`
	Flows   map[string]*Flow  `yaml:"flows"`
	// Inventory groups batch targets: group name → targets (e.g. ssh aliases, kube contexts).
	Inventory map[string][]string `yaml:"inventory"`
	// Keep lists the sessions that autoflow keep maintains.
	Keep []KeepEntry `yaml:"keep"`
	// Notify is the command autoflow keep runs when an entry needs attention (at most one per config).
	Notify *Notify `yaml:"notify"`

	// origin records which file defined each var / secret / flow, for error messages.
	origin map[string]string
}

// Secret describes where a secret comes from; exactly one source must be set. Values never live in the config.
type Secret struct {
	Keychain *KeychainRef `yaml:"keychain"`
	Cotp     *CotpRef     `yaml:"cotp"`
	TOTP     *TOTPRef     `yaml:"totp"`
	OTP      *OTPRef      `yaml:"otp"`
	Command  string       `yaml:"command"`
	Env      string       `yaml:"env"`
}

// KeychainRef points to a generic password in the macOS keychain.
type KeychainRef struct {
	Service string `yaml:"service"`
	Account string `yaml:"account"`
}

// CotpRef gets the current OTP from cotp. Master names the secret holding the cotp master password;
// when empty, the keychain service cotp-master is used.
type CotpRef struct {
	Issuer string `yaml:"issuer"`
	Label  string `yaml:"label"`
	Master string `yaml:"master"`
}

// OTPRef uses an OTP account managed by `autoflow otp` (stored in the macOS keychain).
// Keychain optionally names a keychain file; empty means the default keychain.
type OTPRef struct {
	Name     string `yaml:"name"`
	Keychain string `yaml:"keychain"`
}

// TOTPRef makes autoflow compute the OTP itself (RFC 6238). Seed names the secret holding the base32 seed.
type TOTPRef struct {
	Seed      string `yaml:"seed"`
	Digits    int    `yaml:"digits"`
	Period    int    `yaml:"period"`
	Algorithm string `yaml:"algorithm"`
}

// Source returns the secret's source kind, or "" when none or more than one is set.
func (s Secret) Source() string {
	var kinds []string
	if s.Keychain != nil {
		kinds = append(kinds, "keychain")
	}
	if s.Cotp != nil {
		kinds = append(kinds, "cotp")
	}
	if s.TOTP != nil {
		kinds = append(kinds, "totp")
	}
	if s.OTP != nil {
		kinds = append(kinds, "otp")
	}
	if s.Command != "" {
		kinds = append(kinds, "command")
	}
	if s.Env != "" {
		kinds = append(kinds, "env")
	}
	if len(kinds) != 1 {
		return ""
	}
	return kinds[0]
}

// Flow is a runnable sequence of steps.
type Flow struct {
	Name   string           `yaml:"-"`
	Desc   string           `yaml:"desc"`
	Params map[string]Param `yaml:"params"`
	Guards []Guard          `yaml:"guards"`
	Check  *Check           `yaml:"check"`
	Steps  []Step           `yaml:"steps"`
	// MaxParallel bounds how many steps of a dependency-graph flow run at once (default 4).
	MaxParallel int `yaml:"max_parallel"`
	// OnFail runs when any step fails (or the check still fails afterwards), for rollback / cleanup.
	// Templates can use {{.fail.step}} and {{.fail.error}}; failures inside on_fail are only logged and never replace the original error.
	OnFail []Step `yaml:"on_fail"`
}

// Param is a flow input. When Allow is non-empty, only listed values are accepted.
type Param struct {
	Desc     string   `yaml:"desc"`
	Default  string   `yaml:"default"`
	Required bool     `yaml:"required"`
	Allow    []string `yaml:"allow"`
	// AllowFrom names an inventory group whose members are also allowed (union with Allow).
	AllowFrom string `yaml:"allow_from"`
}

// Restricted reports whether the parameter has an allow list.
func (p Param) Restricted() bool { return len(p.Allow) > 0 || p.AllowFrom != "" }

// Allowed returns every allowed value (Allow ∪ inventory[AllowFrom], deduplicated, order kept).
func (c *Config) Allowed(p Param) []string {
	seen := map[string]bool{}
	var out []string
	for _, v := range append(append([]string{}, p.Allow...), c.Inventory[p.AllowFrom]...) {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

// Guard is a safety check that runs before any step.
type Guard struct {
	// SSHDirect requires the ssh target (a template) to connect without ProxyJump / ProxyCommand.
	SSHDirect string `yaml:"ssh_direct"`
}

// Check tells whether the flow's goal is already met (e.g. logged in); if so the whole flow is skipped.
type Check struct {
	Run     Command  `yaml:"run"`
	OK      string   `yaml:"ok"`
	NotOK   string   `yaml:"not_ok"`
	Timeout Duration `yaml:"timeout"`
	// Expires parses the expiry from the check output: capture group 1 is the time text,
	// parsed with ExpiresLayout (a Go time layout); when unset, common layouts are tried in turn.
	Expires       string `yaml:"expires"`
	ExpiresLayout string `yaml:"expires_layout"`
	// ExpiresIn parses the remaining lifetime: capture group 1 is a Go duration such as 11h41m0s.
	// When both are set, Expires wins.
	ExpiresIn string `yaml:"expires_in"`
	// Browser checks a saved browser session instead of running a command (see BrowserCheck).
	Browser *BrowserCheck `yaml:"browser"`
}

// BrowserCheck opens Goto with the saved session State and passes when the page ends up on
// a URL matching ExpectURL and / or shows ExpectSelector. A missing session fails the check.
type BrowserCheck struct {
	State          string `yaml:"state"`
	Goto           string `yaml:"goto"`
	ExpectURL      string `yaml:"expect_url"`
	ExpectSelector string `yaml:"expect_selector"`
}

// HasExpiry reports whether the check can provide an expiry time.
func (c *Check) HasExpiry() bool { return c != nil && (c.Expires != "" || c.ExpiresIn != "") }

// KeepEntry declares one session (flow + params) to keep alive. Only listed entries are renewed in the background.
type KeepEntry struct {
	Flow   string            `yaml:"flow"`
	Params map[string]string `yaml:"params"`
	// RenewBefore: when the check reports an expiry, renew once less than this remains (default 30m).
	RenewBefore Duration `yaml:"renew_before"`
	// Interval: the longest gap between checks (default 5m, minimum 30s).
	Interval Duration `yaml:"interval"`
	// MinRenewGap: the shortest gap between renewals, so a bad expiry never causes repeated logins (default 10m).
	MinRenewGap Duration `yaml:"min_renew_gap"`
	// MaxFailures: consecutive failures before the entry is disabled and needs a human (default 3).
	MaxFailures int `yaml:"max_failures"`
}

// Events a notify command can subscribe to with on.
const (
	NotifyDisabled  = "disabled"  // an entry was disabled and needs a human
	NotifyFailed    = "failed"    // a renewal failed and will be retried
	NotifyRecovered = "recovered" // an entry is valid again after a disabled / failed notification
	NotifyRenewed   = "renewed"   // a session was renewed
)

// NotifyEvents lists the valid values of notify.on.
var NotifyEvents = []string{NotifyDisabled, NotifyFailed, NotifyRecovered, NotifyRenewed}

// Notify tells you when a kept session needs attention: autoflow keep runs Run for each
// event listed in On (default: only disabled). The event is passed in environment variables
// (AUTOFLOW_EVENT, AUTOFLOW_ENTRY, AUTOFLOW_MESSAGE, ...; see keep.Send), not through
// templates, so error text can never be parsed as shell code. Run can use {{.vars.x}}.
type Notify struct {
	Run Command  `yaml:"run"`
	On  []string `yaml:"on"`
	// Timeout bounds one run of the command (default 30s).
	Timeout Duration `yaml:"timeout"`
}

// Wants reports whether the event should be sent.
func (n *Notify) Wants(event string) bool {
	if n == nil {
		return false
	}
	if len(n.On) == 0 {
		return event == NotifyDisabled
	}
	return slices.Contains(n.On, event)
}

// KeepDefaults returns a copy with defaults filled in.
func (k KeepEntry) KeepDefaults() KeepEntry {
	if k.RenewBefore == 0 {
		k.RenewBefore = Duration(30 * time.Minute)
	}
	if k.Interval == 0 {
		k.Interval = Duration(5 * time.Minute)
	}
	if k.MinRenewGap == 0 {
		k.MinRenewGap = Duration(10 * time.Minute)
	}
	if k.MaxFailures <= 0 {
		k.MaxFailures = 3
	}
	return k
}

// ID is the entry's stable identifier: the flow name plus its sorted params.
func (k KeepEntry) ID() string {
	keys := make([]string, 0, len(k.Params))
	for key := range k.Params {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var id strings.Builder
	id.WriteString(k.Flow)
	for _, key := range keys {
		id.WriteString(" ")
		id.WriteString(key)
		id.WriteString("=")
		id.WriteString(k.Params[key])
	}
	return id.String()
}

// Step is one step of a flow; exactly one of run / interact / ensure is set.
type Step struct {
	Name string `yaml:"name"`
	// ID names the step for needs. Needs lists the IDs of steps that must finish first; when
	// any step of a flow uses needs, the flow runs as a dependency graph (see Flow.IsDAG).
	ID          string    `yaml:"id"`
	Needs       []string  `yaml:"needs"`
	Run         Command   `yaml:"run"`
	Interact    *Interact `yaml:"interact"`
	Ensure      *Ensure   `yaml:"ensure"`
	Browser     *Browser  `yaml:"browser"`
	Register    string    `yaml:"register"`
	When        string    `yaml:"when"`
	Retry       *Retry    `yaml:"retry"`
	Timeout     Duration  `yaml:"timeout"`
	IgnoreError bool      `yaml:"ignore_error"`
	// Sensitive only applies to a run with register: the output is never forwarded, logged or usable in templates;
	// it can only be sent to a prompt with an interact send_reg answer.
	Sensitive bool `yaml:"sensitive"`
	// Outputs and SensitiveOutputs declare named values a run / interact step writes to
	// $AUTOFLOW_OUTPUT, as in GitHub Actions' $GITHUB_OUTPUT: "key=value" lines, or
	// "key<<DELIM" ... "DELIM" for multi-line values. It is a pipe, never a file on disk.
	// They need an id: later steps read ordinary outputs as {{.steps.<id>.outputs.<key>}},
	// sensitive ones only through send_reg: <id>.<key>. A declared output the step did not
	// write fails the step.
	Outputs          []string `yaml:"outputs"`
	SensitiveOutputs []string `yaml:"sensitive_outputs"`
	// Env adds environment variables to a run / interact step's program, on top of autoflow's
	// own environment; Cwd is its working directory (a leading ~/ is the home directory).
	// Both are templates, so they can use vars, params and earlier results, never secrets.
	Env map[string]string `yaml:"env"`
	Cwd string            `yaml:"cwd"`
}

// Kind returns the step kind, or "" when none or more than one is set.
func (s Step) Kind() string {
	var kinds []string
	if !s.Run.IsZero() {
		kinds = append(kinds, "run")
	}
	if s.Interact != nil {
		kinds = append(kinds, "interact")
	}
	if s.Ensure != nil {
		kinds = append(kinds, "ensure")
	}
	if s.Browser != nil {
		kinds = append(kinds, "browser")
	}
	if len(kinds) != 1 {
		return ""
	}
	return kinds[0]
}

// Interact runs a command in a pty and answers prompts matched by regexp.
type Interact struct {
	Run     Command  `yaml:"run"`
	Answers []Answer `yaml:"answers"`
	Success []string `yaml:"success"`
	Fail    []string `yaml:"fail"`
	// Echo controls whether output (with secrets masked) is forwarded to stdout; default true.
	Echo *bool `yaml:"echo"`
	// Handoff hands the terminal to the user after login (see term.Options.Handoff).
	// Only for single interactive runs: not allowed in batch or keep.
	Handoff bool `yaml:"handoff"`
	// Proxy makes this step the data channel of an ssh ProxyCommand: the program's stdin and
	// stdout carry the stream, its prompts are answered on the pty (see term.Options.ProxyOut).
	// It must be the flow's last step and the flow is run with `autoflow proxy`.
	Proxy bool `yaml:"proxy"`
}

// EchoEnabled reports whether output is forwarded.
func (i *Interact) EchoEnabled() bool { return i.Echo == nil || *i.Echo }

// Browser drives a web login in a headless Chromium (Playwright). The session (cookies and
// local storage) is loaded from State before the actions and saved there after they succeed,
// so a check.browser on the same State can tell whether logging in again is needed. Without
// State every run starts from a fresh browser and nothing is saved.
// Intended for web systems you control; it does not try to get past bot detection.
type Browser struct {
	State   string          `yaml:"state"`
	Headed  bool            `yaml:"headed"` // show the window (debugging, or finishing a challenge by hand)
	Actions []BrowserAction `yaml:"actions"`
	// Fail aborts as soon as the page text matches one of these regexps (wrong password,
	// CAPTCHA, new-device verification ...), so nothing is retried against the account.
	Fail []string `yaml:"fail"`
}

// BrowserAction is one step on the page; exactly one field is set. Selectors are Playwright
// selectors (CSS, text=..., role=...). Waits poll the page and stop early on a Fail match.
type BrowserAction struct {
	Goto    string        `yaml:"goto"`
	Fill    *BrowserFill  `yaml:"fill"`
	Click   string        `yaml:"click"`
	Press   *BrowserPress `yaml:"press"`
	WaitFor string        `yaml:"wait_for"` // a selector that must become visible
	WaitURL string        `yaml:"wait_url"` // a regexp the page URL must match
}

// Kind returns the action kind, or "" when none or more than one is set.
func (a BrowserAction) Kind() string {
	var kinds []string
	for k, set := range map[string]bool{"goto": a.Goto != "", "fill": a.Fill != nil, "click": a.Click != "",
		"press": a.Press != nil, "wait_for": a.WaitFor != "", "wait_url": a.WaitURL != ""} {
		if set {
			kinds = append(kinds, k)
		}
	}
	if len(kinds) != 1 {
		return ""
	}
	return kinds[0]
}

// BrowserFill types a value into an input: exactly one of Text (literal), Send (secret name)
// or SendReg (register name), as in interact answers.
type BrowserFill struct {
	Selector string `yaml:"selector"`
	Text     string `yaml:"text"`
	Send     string `yaml:"send"`
	SendReg  string `yaml:"send_reg"`
}

// BrowserPress presses a key (e.g. Enter) in the element.
type BrowserPress struct {
	Selector string `yaml:"selector"`
	Key      string `yaml:"key"`
}

// Answer is one prompt / reply rule. Exactly one of Send (secret name), Text (literal) or SendReg (register name).
type Answer struct {
	Expect  string `yaml:"expect"`
	Send    string `yaml:"send"`
	Text    string `yaml:"text"`
	SendReg string `yaml:"send_reg"`
	// Max is how many times the same prompt may be answered (default 1); beyond that the run aborts so a wrong credential cannot lock the account.
	Max int `yaml:"max"`
}

// MaxTimes returns the effective answer limit.
func (a Answer) MaxTimes() int {
	if a.Max <= 0 {
		return 1
	}
	return a.Max
}

// Ensure references another flow: skipped when its check passes, run otherwise.
type Ensure struct {
	Flow   string            `yaml:"flow"`
	Params map[string]string `yaml:"params"`
}

// UnmarshalYAML allows the short form `ensure: teleport`.
func (e *Ensure) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		e.Flow = n.Value
		return nil
	}
	type raw Ensure
	return n.Decode((*raw)(e))
}

// Retry is the retry policy; Times is the number of extra attempts.
type Retry struct {
	Times int      `yaml:"times"`
	Delay Duration `yaml:"delay"`
}

// Command is either a string (run with /bin/sh -c) or a string list (exec'd directly, no shell).
type Command struct {
	Shell string
	Argv  []string
}

// IsZero reports whether the command is unset.
func (c Command) IsZero() bool { return c.Shell == "" && len(c.Argv) == 0 }

// String is used for logs and dry-run output.
func (c Command) String() string {
	if c.Shell != "" {
		return c.Shell
	}
	return strings.Join(c.Argv, " ")
}

// UnmarshalYAML accepts both a string and a string list.
func (c *Command) UnmarshalYAML(n *yaml.Node) error {
	switch n.Kind {
	case yaml.ScalarNode:
		c.Shell = n.Value
		return nil
	case yaml.SequenceNode:
		return n.Decode(&c.Argv)
	default:
		return fmt.Errorf("line %d: a command must be a string or a list of strings", n.Line)
	}
}

// Duration accepts values such as "30s" or "5m".
type Duration time.Duration

// D converts to time.Duration.
func (d Duration) D() time.Duration { return time.Duration(d) }

// UnmarshalYAML parses a duration string.
func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	v, err := time.ParseDuration(n.Value)
	if err != nil {
		return fmt.Errorf("line %d: invalid duration %q: %w", n.Line, n.Value, err)
	}
	if v < 0 {
		return fmt.Errorf("line %d: duration must not be negative: %q", n.Line, n.Value)
	}
	*d = Duration(v)
	return nil
}

// DefaultPath returns the default config path: $AUTOFLOW_CONFIG, else ~/.config/autoflow.
func DefaultPath() string {
	if p := os.Getenv("AUTOFLOW_CONFIG"); p != "" {
		return p
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "autoflow.yaml"
	}
	return filepath.Join(home, ".config", "autoflow")
}

// Load reads a file or a directory and merges it.
func Load(path string) (*Config, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	files := []string{path}
	if info.IsDir() {
		files, err = yamlFiles(path)
		if err != nil {
			return nil, err
		}
		if len(files) == 0 {
			return nil, fmt.Errorf("config directory %s has no *.yaml / *.yml files", path)
		}
	}
	merged := &Config{
		Vars:      map[string]string{},
		Secrets:   map[string]Secret{},
		Flows:     map[string]*Flow{},
		Inventory: map[string][]string{},
		origin:    map[string]string{},
	}
	for _, f := range files {
		c, err := parseFile(f)
		if err != nil {
			return nil, err
		}
		if err := merged.merge(c, f); err != nil {
			return nil, err
		}
	}
	for name, f := range merged.Flows {
		f.Name = name
	}
	return merged, nil
}

// Origin returns the file that defined a flow / secret / var.
func (c *Config) Origin(kind, name string) string { return c.origin[kind+"/"+name] }

func yamlFiles(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read config directory %s: %w", dir, err)
	}
	var out []string
	for _, e := range entries {
		ext := strings.ToLower(filepath.Ext(e.Name()))
		if e.IsDir() || strings.HasPrefix(e.Name(), ".") || (ext != ".yaml" && ext != ".yml") {
			continue
		}
		out = append(out, filepath.Join(dir, e.Name()))
	}
	sort.Strings(out)
	return out, nil
}

func parseFile(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return Parse(data, path)
}

// Parse parses one YAML document; name is only used in error messages.
func Parse(data []byte, name string) (*Config, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var c Config
	if err := dec.Decode(&c); err != nil {
		if errors.Is(err, io.EOF) {
			return &Config{}, nil
		}
		return nil, fmt.Errorf("parse %s: %w", name, err)
	}
	if c.Version != 0 && c.Version != 1 {
		return nil, fmt.Errorf("parse %s: unsupported version %d (only 1 is supported)", name, c.Version)
	}
	for n, f := range c.Flows {
		if f != nil {
			f.Name = n
		}
	}
	return &c, nil
}

func (c *Config) merge(o *Config, file string) error {
	for k, v := range o.Vars {
		if prev, ok := c.origin["var/"+k]; ok {
			return fmt.Errorf("var %q is defined in both %s and %s", k, prev, file)
		}
		c.Vars[k] = v
		c.origin["var/"+k] = file
	}
	for k, v := range o.Secrets {
		if prev, ok := c.origin["secret/"+k]; ok {
			return fmt.Errorf("secret %q is defined in both %s and %s", k, prev, file)
		}
		c.Secrets[k] = v
		c.origin["secret/"+k] = file
	}
	c.Keep = append(c.Keep, o.Keep...)
	if o.Notify != nil {
		if prev, ok := c.origin["notify/"]; ok {
			return fmt.Errorf("notify is defined in both %s and %s", prev, file)
		}
		c.Notify = o.Notify
		c.origin["notify/"] = file
	}
	for k, v := range o.Inventory {
		if prev, ok := c.origin["inventory/"+k]; ok {
			return fmt.Errorf("inventory group %q is defined in both %s and %s", k, prev, file)
		}
		c.Inventory[k] = v
		c.origin["inventory/"+k] = file
	}
	for k, v := range o.Flows {
		if prev, ok := c.origin["flow/"+k]; ok {
			return fmt.Errorf("flow %q is defined in both %s and %s", k, prev, file)
		}
		if v == nil {
			return fmt.Errorf("flow %q (%s) is empty", k, file)
		}
		c.Flows[k] = v
		c.origin["flow/"+k] = file
	}
	return nil
}

// GroupNames returns the inventory group names, sorted.
func (c *Config) GroupNames() []string {
	names := make([]string, 0, len(c.Inventory))
	for n := range c.Inventory {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// IsDAG reports whether the flow runs as a dependency graph: some step declares needs.
// Steps then start as soon as the steps they need have finished, up to MaxParallel at a
// time; steps without needs start right away. Other flows run their steps in order.
func (f *Flow) IsDAG() bool {
	for _, s := range f.Steps {
		if len(s.Needs) > 0 {
			return true
		}
	}
	return false
}

// HasProxy reports whether the flow has a proxy step.
func (f *Flow) HasProxy() bool {
	for _, s := range f.Steps {
		if s.Interact != nil && s.Interact.Proxy {
			return true
		}
	}
	return false
}

// UsesHandoff reports whether the flow, or any flow it ensures, has a handoff step.
func (c *Config) UsesHandoff(name string) bool { return c.HandoffCount(name) > 0 }

// HandoffCount counts handoff steps in the flow and every flow it ensures (each flow once).
func (c *Config) HandoffCount(name string) int {
	return c.handoffCount(name, map[string]bool{})
}

func (c *Config) handoffCount(name string, seen map[string]bool) int {
	f, ok := c.Flows[name]
	if !ok || seen[name] {
		return 0
	}
	seen[name] = true
	n := 0
	for _, s := range append(append([]Step{}, f.Steps...), f.OnFail...) {
		if s.Interact != nil && s.Interact.Handoff {
			n++
		}
		if s.Ensure != nil {
			n += c.handoffCount(s.Ensure.Flow, seen)
		}
	}
	return n
}

// FlowNames returns the flow names, sorted.
func (c *Config) FlowNames() []string {
	names := make([]string, 0, len(c.Flows))
	for n := range c.Flows {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}
