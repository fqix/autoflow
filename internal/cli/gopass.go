package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	"github.com/fqix/autoflow/internal/config"
	"github.com/fqix/autoflow/internal/secret"
	"github.com/fqix/autoflow/internal/term"
)

const gopassLong = `Set up and write the gopass password store that gopass sources read, without the gopass
command. autoflow uses gopass's own configuration and directories (the root store is
~/.local/share/gopass/stores/root unless gopass's configuration says otherwise), so the gopass
command, where there is one, sees the same store.

An age store is unlocked with its passphrase: autoflow takes it from the secret the config
names as gopass_key (a keychain, command or env source), else asks for it on the terminal
(hidden, gives up after 1 minute), and hands it to gopass, so neither gopass's age agent nor
pinentry is needed. Values are never taken from the command line.`

func newGopassCmd(a *app) *cobra.Command {
	c := &cobra.Command{Use: "gopass", Short: "set up and write the gopass store, without the gopass command", Long: gopassLong}
	group(a, c)
	c.AddCommand(newGopassInitCmd(a), newGopassSetCmd(a), newGopassImportCmd(a), newGopassLsCmd(a))
	return c
}

func newGopassInitCmd(a *app) *cobra.Command {
	return &cobra.Command{
		Use:   "init",
		Short: "set up an age store as gopass's root store",
		Long: `Set up an age store as gopass's root store: a new age identity, encrypted with the
passphrase in gopass's identities file (an existing identities file is reused when the
passphrase opens it), and the store's recipients file. The store is a plain directory, without
git. The passphrase comes from gopass_key, else it is asked for twice on the terminal.`,
		Example: `  autoflow gopass init`,
		Args:    cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			return exit(gopassInit(context.Background(), a.o, a.stderr))
		},
	}
}

func newGopassSetCmd(a *app) *cobra.Command {
	var field string
	c := &cobra.Command{
		Use:   "set <name>",
		Short: "write a password, or with --field another line, into an entry",
		Long: `Write the password (the entry's first line) or, with --field, a "key: value" line such as
user, url or otpauth into a gopass entry. The value is asked for twice on the terminal without
echo, or read from a pipe. An existing entry is only changed with --force; its other lines
stay as they are.`,
		Example: `  autoflow gopass set work/vpn
  autoflow gopass set work/vpn --field user --force
  pbpaste | autoflow gopass set work/vpn --field otpauth --force`,
		Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			return exit(gopassSet(context.Background(), args[0], field, a.o, a.stderr))
		},
	}
	c.Flags().StringVar(&field, "field", "", `write this "key: value" line instead of the password`)
	c.Flags().BoolVar(&a.o.force, "force", false, "change an existing entry")
	return c
}

func newGopassImportCmd(a *app) *cobra.Command {
	var all bool
	var prefix string
	var fromSecrets []string
	c := &cobra.Command{
		Use:   "import [name ...]",
		Short: "copy autoflow's passwords and OTP accounts, or config secrets, into gopass",
		Long: `Copy entries into gopass. Each autoflow password entry and OTP account (autoflow pass /
autoflow otp) called name, or with --all every one, becomes the gopass entry <prefix><name>:
the password as its first line, user and url as lines, and the OTP account's otpauth:// link
as an otpauth line, which a gopass source reads with otp: true. --secret <secret>=<entry>
copies the value of a secret of the config (a keychain, command or env source) as the
password of a gopass entry. An entry that gopass already has is skipped unless --force.
Nothing is printed but names; --dry-run writes nothing.`,
		Example: `  autoflow gopass import --all --dry-run
  autoflow gopass import teleport jumpserver
  autoflow gopass import --secret teleport_pw=teleport --secret otp_master=autoflow/otp-key --force`,
		RunE: func(c *cobra.Command, args []string) error {
			if !all && len(args) == 0 && len(fromSecrets) == 0 {
				fmt.Fprintln(a.stderr, "❌ name the entries to copy, or use --all or --secret")
				return exit(exitUsage)
			}
			if all && len(args) > 0 {
				fmt.Fprintln(a.stderr, "❌ --all and entry names cannot be combined")
				return exit(exitUsage)
			}
			return exit(gopassImport(context.Background(), a, args, all, prefix, fromSecrets))
		},
	}
	a.keychainFlag(c)
	c.Flags().BoolVar(&all, "all", false, "copy every autoflow password entry and OTP account")
	c.Flags().StringVar(&prefix, "prefix", "", "put the entries under this prefix, e.g. autoflow/")
	c.Flags().StringArrayVar(&fromSecrets, "secret", nil, "copy a config secret: <secret>=<gopass entry> (repeatable)")
	c.Flags().BoolVar(&a.o.force, "force", false, "replace entries that gopass already has")
	c.Flags().BoolVar(&a.o.dryRun, "dry-run", false, "show what would be written, write nothing")
	return c
}

func newGopassLsCmd(a *app) *cobra.Command {
	return &cobra.Command{
		Use:     "ls",
		Short:   "list the names of the gopass entries",
		Long:    "List the names of the entries of the gopass store on stdout. Nothing is decrypted.",
		Example: "  autoflow gopass ls",
		Args:    cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			names, err := (secret.GopassStore{}).List(context.Background())
			if err != nil {
				fmt.Fprintln(a.stderr, "❌", err)
				return exit(exitFailed)
			}
			for _, n := range names {
				fmt.Fprintln(a.stdout, n)
			}
			return exit(exitOK)
		},
	}
}

// askGopassKey asks for the passphrase on the terminal. No terminal gives (nil, nil).
func askGopassKey(what string) ([]byte, error) {
	pw, err := askMasterKey(fmt.Sprintf("%s (hidden; gives up after %s): ", what, masterKeyWait))
	switch {
	case errors.Is(err, errNoTerminal):
		return nil, nil
	case errors.Is(err, term.ErrPromptTimeout):
		return nil, fmt.Errorf("no gopass passphrase was entered within %s: run the command again, or name the secret that holds it as gopass_key", masterKeyWait)
	case err != nil:
		secret.Wipe(pw)
		return nil, fmt.Errorf("read the gopass passphrase: %w", err)
	}
	return pw, nil
}

// readConfiguredGopassKey returns the passphrase from the secret the config names as
// gopass_key. A config that names none gives nothing; a source that gives nothing is not
// fatal: note says why, and the terminal is next.
func readConfiguredGopassKey(ctx context.Context, cfg *config.Config) (pw []byte, src, note string, err error) {
	if cfg == nil || cfg.GopassKey == "" {
		return nil, "", "", nil
	}
	src = "gopass_key (secret " + cfg.GopassKey + ")"
	lctx, cancel := context.WithTimeout(ctx, masterKeyWait)
	defer cancel()
	pw, rerr := secret.NewResolver(cfg.Secrets).Resolve(lctx, cfg.GopassKey)
	if v := cfg.Secrets[cfg.GopassKey].Env; v != "" {
		_ = os.Unsetenv(v) // not inherited by what autoflow starts
	}
	switch {
	case lctx.Err() == context.DeadlineExceeded:
		secret.Wipe(pw)
		return nil, src, "", fmt.Errorf("%s did not provide the gopass passphrase within %s", src, masterKeyWait)
	case rerr != nil:
		return nil, src, fmt.Sprintf("%s gave no passphrase: %v", src, rerr), nil
	case len(pw) == 0:
		return nil, src, src + " is empty", nil
	}
	return pw, src, "", nil
}

// needGopassKey makes sure the passphrase of the gopass store's age identities is at hand
// before a command that reads or writes the store: from the secret the config names as
// gopass_key, else, when the root store is an age store that gopass would unlock through
// pinentry (its agent is not turned on), asked for on the terminal. Without a terminal
// unlocking stays with gopass. The passphrase is checked against the identities right away,
// so that a wrong one stops the command before a flow starts. cfg may be nil.
func (o *opts) needGopassKey(ctx context.Context, cfg *config.Config, stderr io.Writer) error {
	if o.gopassKey != nil {
		return nil
	}
	pw, src, note, err := readConfiguredGopassKey(ctx, cfg)
	if err != nil {
		return err
	}
	if pw == nil {
		if !secret.GopassUsesAge() {
			return nil
		}
		if note != "" {
			fmt.Fprintln(stderr, "🟡", note)
		}
		if pw, err = askGopassKey("gopass passphrase"); err != nil || pw == nil {
			return err
		}
		src = "the terminal"
	}
	if err := (secret.GopassStore{Passphrase: pw}).CheckPassphrase(); err != nil {
		secret.Wipe(pw)
		return fmt.Errorf("%s: %w", src, err)
	}
	o.gopassKey, o.gopassKeySrc = pw, src
	return nil
}

// usesGopass reports whether one of the secrets (expanded) is a gopass source.
func usesGopass(cfg *config.Config, secrets []string) bool {
	for _, n := range secrets {
		if cfg.Secrets[n].Gopass != nil {
			return true
		}
	}
	return false
}

func gopassInit(ctx context.Context, o *opts, stderr io.Writer) int {
	cfg, note := otpConfig(o.config)
	pw, src, cnote, err := readConfiguredGopassKey(ctx, cfg)
	if err != nil {
		fmt.Fprintln(stderr, "❌", err)
		return exitUsage
	}
	if pw == nil {
		for _, n := range []string{note, cnote} {
			if n != "" {
				fmt.Fprintln(stderr, "🟡", n)
			}
		}
		// Nothing can confirm a mistyped passphrase later: it would lock the store for good.
		if pw, err = askGopassKey("passphrase for the new gopass store"); err == nil && pw != nil {
			var again []byte
			again, err = askGopassKey("once more")
			if err == nil && !bytes.Equal(pw, again) {
				err = errors.New("the two entries are not the same; nothing was set up")
			}
			secret.Wipe(again)
		}
		switch {
		case err != nil:
			secret.Wipe(pw)
			fmt.Fprintln(stderr, "❌", err)
			return exitUsage
		case pw == nil:
			fmt.Fprintln(stderr, "❌ a new gopass store needs a passphrase: run autoflow gopass init in a terminal, or name the secret that holds it as gopass_key")
			return exitUsage
		case len(pw) == 0:
			fmt.Fprintln(stderr, "❌ the passphrase must not be empty")
			return exitUsage
		}
		src = "the terminal"
	}
	defer secret.Wipe(pw)
	res, err := (secret.GopassStore{Passphrase: pw}).Init(ctx)
	if err != nil {
		fmt.Fprintln(stderr, "❌", err)
		return exitFailed
	}
	fmt.Fprintf(stderr, "✅ set up the gopass store %s (age, without git; passphrase from %s)\n", res.Store, src)
	if res.NewIdentity {
		fmt.Fprintf(stderr, "📄 new age identity %s in %s, encrypted with the passphrase\n", res.Recipient, res.Identities)
	} else {
		fmt.Fprintf(stderr, "📄 reused the age identity %s in %s\n", res.Recipient, res.Identities)
	}
	if src == "the terminal" {
		fmt.Fprintln(stderr, "💡 to run flows without being asked, keep the passphrase in a keychain item and name that secret as gopass_key")
	}
	return exitOK
}

func gopassSet(ctx context.Context, name, field string, o *opts, stderr io.Writer) int {
	cfg, _ := otpConfig(o.config)
	if err := o.needGopassKey(ctx, cfg, stderr); err != nil {
		fmt.Fprintln(stderr, "❌", err)
		return exitUsage
	}
	what := "the password"
	if field != "" {
		what = "the " + field + " line"
	}
	v, err := readNewValue(fmt.Sprintf("Value of %s of %s", what, name), stderr)
	if err != nil {
		fmt.Fprintln(stderr, "❌", err)
		return exitUsage
	}
	defer secret.Wipe(v)
	var c secret.GopassChange
	if field == "" {
		pw := string(v)
		c.Password = &pw
	} else {
		c.Fields = map[string]string{field: string(v)}
	}
	if _, err := (secret.GopassStore{Passphrase: o.gopassKey}).Set(ctx, name, c, o.force); err != nil {
		fmt.Fprintln(stderr, "❌", err)
		if !o.force && strings.Contains(err.Error(), "already has an entry") {
			fmt.Fprintln(stderr, "💡 --force changes it; its other lines stay as they are")
		}
		return exitFailed
	}
	fmt.Fprintf(stderr, "✅ wrote %s of gopass entry %s\n", what, name)
	return exitOK
}

// readNewValue reads a value twice without echo on a terminal, since nothing can confirm a
// mistyped one later, or one line from a pipe.
func readNewValue(prompt string, stderr io.Writer) ([]byte, error) {
	v, err := term.ReadSecretLine(passStdin, stderr, prompt+" (hidden): ")
	if err != nil {
		secret.Wipe(v)
		return nil, fmt.Errorf("read the value: %w", err)
	}
	if len(v) == 0 {
		return nil, errors.New("the value is empty; nothing was written")
	}
	if !term.IsTerminal(passStdin) {
		return v, nil
	}
	again, err := term.ReadSecretLine(passStdin, stderr, "Once more: ")
	defer secret.Wipe(again)
	if err != nil || !bytes.Equal(v, again) {
		secret.Wipe(v)
		if err == nil {
			err = errors.New("the two entries are not the same; nothing was written")
		}
		return nil, err
	}
	return v, nil
}

// gopassPlan is one entry gopass import writes.
type gopassPlan struct {
	change secret.GopassChange
	from   []string // what it is made of, for the log: "password", "user", "otpauth"...
}

func gopassImport(ctx context.Context, a *app, names []string, all bool, prefix string, fromSecrets []string) int {
	o, stderr := a.o, a.stderr
	plan := map[string]*gopassPlan{}
	entry := func(name string) *gopassPlan {
		if plan[name] == nil {
			plan[name] = &gopassPlan{change: secret.GopassChange{Fields: map[string]string{}}}
		}
		return plan[name]
	}

	var cfg *config.Config
	if len(fromSecrets) > 0 {
		var err error
		if cfg, err = loadLinted(o.config); err != nil {
			fmt.Fprintln(stderr, "❌", err)
			return exitUsage
		}
	} else {
		cfg, _ = otpConfig(o.config)
	}

	if all || len(names) > 0 {
		store, err := a.otpStore(ctx, keyIfProtected)
		if err != nil {
			return exitUsage // otpStore reported it
		}
		exp, err := store.Export(ctx, names, true)
		if err != nil {
			fmt.Fprintln(stderr, "❌", err)
			return exitFailed
		}
		for _, p := range exp.Passwords {
			e := entry(prefix + p.Name)
			pw := p.Password
			e.change.Password = &pw
			e.from = append(e.from, "password")
			for k, v := range map[string]string{"user": p.User, "url": p.URL} {
				if v != "" {
					e.change.Fields[k] = v
				}
			}
		}
		for _, x := range exp.OTP {
			e := entry(prefix + x.Name)
			e.change.Fields["otpauth"] = x.URI
		}
	}
	for _, spec := range fromSecrets {
		sname, ename, ok := strings.Cut(spec, "=")
		s, defined := cfg.Secrets[sname]
		switch src := s.Source(); {
		case !ok || sname == "" || ename == "":
			fmt.Fprintf(stderr, "❌ --secret %q: write it as <secret>=<gopass entry>\n", spec)
			return exitUsage
		case !defined:
			fmt.Fprintf(stderr, "❌ --secret %s: the config has no secret %q\n", spec, sname)
			return exitUsage
		case src != "keychain" && src != "command" && src != "env":
			fmt.Fprintf(stderr, "❌ --secret %s: %q is a %s source; only keychain, command and env sources hold a value to copy\n", spec, sname, src)
			return exitUsage
		}
		e := entry(ename)
		if e.change.Password != nil {
			fmt.Fprintf(stderr, "❌ --secret %s: gopass entry %s already gets a password from another source\n", spec, ename)
			return exitUsage
		}
		var v []byte
		if !o.dryRun {
			var err error
			if v, err = secret.NewResolver(cfg.Secrets).Resolve(ctx, sname); err != nil {
				fmt.Fprintf(stderr, "❌ --secret %s: %v\n", spec, err)
				return exitFailed
			}
		}
		pw := string(v)
		secret.Wipe(v)
		e.change.Password = &pw
		e.from = append(e.from, "password from secret "+sname)
	}

	if !o.dryRun {
		if err := o.needGopassKey(ctx, cfg, stderr); err != nil {
			fmt.Fprintln(stderr, "❌", err)
			return exitUsage
		}
	}
	gs := secret.GopassStore{Passphrase: o.gopassKey}
	entries := make([]string, 0, len(plan))
	for n := range plan {
		entries = append(entries, n)
	}
	sort.Strings(entries)
	written, skipped, failed := 0, 0, 0
	for _, n := range entries {
		p := plan[n]
		parts := append([]string{}, p.from...)
		for k := range p.change.Fields {
			parts = append(parts, k)
		}
		sort.Strings(parts)
		desc := strings.Join(parts, ", ")
		exists, err := gs.Exists(ctx, n)
		switch {
		case err != nil:
			fmt.Fprintln(stderr, "❌", err)
			return exitFailed
		case exists && !o.force:
			fmt.Fprintf(stderr, "⏩ gopass entry %s exists; skipped (--force replaces its %s)\n", n, desc)
			skipped++
			continue
		case o.dryRun:
			fmt.Fprintf(stderr, "📝 would write gopass entry %s: %s\n", n, desc)
			written++
			continue
		}
		if _, err := gs.Set(ctx, n, p.change, o.force); err != nil {
			fmt.Fprintln(stderr, "❌", err)
			failed++
			continue
		}
		fmt.Fprintf(stderr, "✅ wrote gopass entry %s: %s\n", n, desc)
		written++
	}
	verb := "written"
	if o.dryRun {
		verb = "to write"
	}
	fmt.Fprintf(stderr, "📊 %d %s, %d skipped, %d failed\n", written, verb, skipped, failed)
	if failed > 0 {
		return exitFailed
	}
	return exitOK
}
