package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	"github.com/fqix/autoflow/internal/config"
	"github.com/fqix/autoflow/internal/secret"
	"github.com/fqix/autoflow/internal/term"
)

const keepassLong = `Create and write the KeePass database (KDBX 4) that keepass sources read. KeePassXC and
the other KeePass apps open the same file.

The database is keepass.file in the config, else $AUTOFLOW_KEEPASS_FILE, else
~/.local/share/autoflow/secrets.kdbx ($XDG_DATA_HOME/autoflow/secrets.kdbx when that is set).
It is unlocked with its passphrase, from the secret the config names as keepass.key (a
keychain, command or env source), else asked for on the terminal (hidden, gives up after 1
minute), together with keepass.key_file when the config names one. An entry is named by its
path below the root group: groups and title separated by /, such as work/vpn. Values are never
taken from the command line.

autoflow opens databases that use the Argon2d or AES-KDF key derivation (not Argon2id) and
writes only KDBX 4 ones; it changes the file only while no other program has changed it.`

func newKeepassCmd(a *app) *cobra.Command {
	c := &cobra.Command{Use: "keepass", Short: "create and write the KeePass database that keepass sources read", Long: keepassLong}
	group(a, c)
	c.AddCommand(newKeepassInitCmd(a), newKeepassSetCmd(a), newKeepassImportCmd(a), newKeepassExportCmd(a), newKeepassLsCmd(a))
	return c
}

func newKeepassInitCmd(a *app) *cobra.Command {
	return &cobra.Command{
		Use:   "init",
		Short: "create the KeePass database",
		Long: `Create a new, empty KeePass database (KDBX 4, Argon2d over 64 MiB, ChaCha20) where the
config says it is, locked with the passphrase and keepass.key_file, if the config names one
(the key file must exist). The key derivation is tuned to take about half a second here. The
passphrase comes from keepass.key, else it is asked for twice on the terminal. An existing file
is left alone.`,
		Example: `  autoflow keepass init`,
		Args:    cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			return exit(keepassInit(context.Background(), a.o, a.stderr))
		},
	}
}

func newKeepassSetCmd(a *app) *cobra.Command {
	var field string
	c := &cobra.Command{
		Use:   "set <entry>",
		Short: "write a password, or with --field another field, into an entry",
		Long: `Write the password or, with --field, another field of a KeePass entry: one of KeePass's
(UserName, URL, Notes), otp (the otpauth:// link or base32 seed that otp: true reads) or a
custom one, which is stored protected like the password. The groups on the entry's path are
created as needed. The value is asked for twice on the terminal (hidden: a * shows for each
character), or read from a pipe. An existing entry is only changed with --force; its earlier
state goes into its history and its other fields stay as they are.`,
		Example: `  autoflow keepass set work/vpn
  autoflow keepass set work/vpn --field UserName --force
  pbpaste | autoflow keepass set work/vpn --field otp --force`,
		Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			return exit(keepassSet(context.Background(), args[0], field, a.o, a.stderr))
		},
	}
	c.Flags().StringVar(&field, "field", "", "write this field instead of the password (UserName, URL, Notes, otp, ...)")
	c.Flags().BoolVar(&a.o.force, "force", false, "change an existing entry")
	return c
}

func newKeepassImportCmd(a *app) *cobra.Command {
	var all bool
	var prefix string
	var fromSecrets []string
	c := &cobra.Command{
		Use:   "import [name ...]",
		Short: "copy autoflow's passwords and OTP accounts, or config secrets, into KeePass",
		Long: `Copy entries into the KeePass database. Each autoflow password entry and OTP account
(autoflow pass / autoflow otp) called name, or with --all every one, becomes the KeePass entry
<prefix><name>: the password with UserName and URL, and the OTP account's otpauth:// link as
the otp field, which a keepass source reads with otp: true. --secret <secret>=<entry>[#<field>]
copies the value of a secret of the config (a keychain, command or env source) into a field of
a KeePass entry, by default its Password; an otpauth:// link goes into #otp. An entry that KeePass
already has is skipped unless --force. Nothing is printed but names; --dry-run reads no secret
and writes nothing, but unlocks the database to tell which entries exist.`,
		Example: `  autoflow keepass import --all --dry-run
  autoflow keepass import teleport jumpserver
  autoflow keepass import --secret teleport_pw=teleport --secret teleport_seed=teleport#otp`,
		RunE: func(c *cobra.Command, args []string) error {
			if !all && len(args) == 0 && len(fromSecrets) == 0 {
				fmt.Fprintln(a.stderr, "❌ name the entries to copy, or use --all or --secret")
				return exit(exitUsage)
			}
			if all && len(args) > 0 {
				fmt.Fprintln(a.stderr, "❌ --all and entry names cannot be combined")
				return exit(exitUsage)
			}
			return exit(keepassImport(context.Background(), a, args, all, prefix, fromSecrets))
		},
	}
	a.keychainFlag(c)
	c.Flags().BoolVar(&all, "all", false, "copy every autoflow password entry and OTP account")
	c.Flags().StringVar(&prefix, "prefix", "", "put the entries under this group path, e.g. autoflow/")
	c.Flags().StringArrayVar(&fromSecrets, "secret", nil, "copy a config secret: <secret>=<entry>[#<field>] (repeatable)")
	c.Flags().BoolVar(&a.o.force, "force", false, "change entries that KeePass already has")
	c.Flags().BoolVar(&a.o.dryRun, "dry-run", false, "show what would be written, write nothing")
	return c
}

func newKeepassExportCmd(a *app) *cobra.Command {
	var all bool
	var prefix string
	c := &cobra.Command{
		Use:   "export [name ...]",
		Short: "write KeePass entries as an export that autoflow pass import reads",
		Long: `Write KeePass entries as JSON in the format of autoflow pass export, so that autoflow pass
import reads it: the entry <prefix><name> for each name, or with --all every entry under
--prefix, called by its path without the prefix (the reverse of keepass import --prefix). An
entry's Password, UserName and URL become a password entry, its otp field (an otpauth:// link
or a bare base32 seed) an OTP account of the same name. Notes, other fields, attachments and
history have no place in an export; their field names are listed on stderr, never values.

autoflow's stores take names of letters, digits, _ . and - that start with a letter: an entry
whose name is not one (a path with /) stops the export before anything is written, so name the
entries to export or use --prefix.

The secrets are encrypted with the OTP master key (AUTOFLOW_OTP_KEY, otp_key, or asked for on
the terminal), exactly as autoflow pass export writes them, so the export can only be imported
with that key. --plain writes them in the clear: treat that output like the passwords
themselves. The output goes to stdout, or with --out into a new file that only you can read.`,
		Example: `  autoflow keepass export --all --prefix af/ --out ~/autoflow-backup.json
  autoflow keepass export teleport jumpserver | autoflow pass import -`,
		RunE: func(c *cobra.Command, args []string) error {
			if !all && len(args) == 0 {
				fmt.Fprintln(a.stderr, "❌ name the entries to export, or use --all")
				return exit(exitUsage)
			}
			if all && len(args) > 0 {
				fmt.Fprintln(a.stderr, "❌ --all and entry names cannot be combined")
				return exit(exitUsage)
			}
			return exit(keepassExport(context.Background(), a, args, all, prefix))
		},
	}
	c.Flags().BoolVar(&all, "all", false, "export every entry under --prefix")
	c.Flags().StringVar(&prefix, "prefix", "", "export the entries under this group path, without it in their names, e.g. af/")
	c.Flags().BoolVar(&a.o.plain, "plain", false, "write the secrets in the clear")
	c.Flags().StringVar(&a.o.out, "out", "", "write to this new file (mode 0600) instead of stdout")
	c.Flags().BoolVar(&a.o.force, "force", false, "replace the file given with --out")
	return c
}

func newKeepassLsCmd(a *app) *cobra.Command {
	return &cobra.Command{
		Use:     "ls",
		Short:   "list the paths of the KeePass entries",
		Long:    "List the paths of the entries of the KeePass database on stdout. The database is unlocked for it: KeePass encrypts the names too.",
		Example: "  autoflow keepass ls",
		Args:    cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			cfg, err := keepassConfig(a.o.config)
			if err == nil {
				err = a.o.needKeepassKey(context.Background(), cfg, true, a.stderr)
			}
			if err != nil {
				fmt.Fprintln(a.stderr, "❌", err)
				return exit(exitUsage)
			}
			names, err := a.o.keepass.Names()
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

// askKeepassKey asks for the passphrase on the terminal. No terminal gives (nil, nil).
func askKeepassKey(what string) ([]byte, error) {
	pw, err := askMasterKey(fmt.Sprintf("%s (hidden; gives up after %s): ", what, masterKeyWait))
	switch {
	case errors.Is(err, errNoTerminal):
		return nil, nil
	case errors.Is(err, term.ErrPromptTimeout):
		return nil, fmt.Errorf("no KeePass passphrase was entered within %s: run the command again, or name the secret that holds it as keepass.key", masterKeyWait)
	case err != nil:
		secret.Wipe(pw)
		return nil, fmt.Errorf("read the KeePass passphrase: %w", err)
	}
	return pw, nil
}

// readConfiguredKeepassKey returns the passphrase from the secret the config names as
// keepass.key. A config that names none gives nothing; a source that gives nothing is not
// fatal: note says why, and the terminal is next.
func readConfiguredKeepassKey(ctx context.Context, cfg *config.Config) (pw []byte, src, note string, err error) {
	if cfg == nil || cfg.Keepass == nil || cfg.Keepass.Key == "" {
		return nil, "", "", nil
	}
	name := cfg.Keepass.Key
	src = "keepass.key (secret " + name + ")"
	lctx, cancel := context.WithTimeout(ctx, masterKeyWait)
	defer cancel()
	pw, rerr := secret.NewResolver(cfg.Secrets).Resolve(lctx, name)
	if v := cfg.Secrets[name].Env; v != "" {
		_ = os.Unsetenv(v) // not inherited by what autoflow starts
	}
	switch {
	case lctx.Err() == context.DeadlineExceeded:
		secret.Wipe(pw)
		return nil, src, "", fmt.Errorf("%s did not provide the KeePass passphrase within %s", src, masterKeyWait)
	case rerr != nil:
		return nil, src, fmt.Sprintf("%s gave no passphrase: %v", src, rerr), nil
	case len(pw) == 0:
		return nil, src, src + " is empty", nil
	}
	return pw, src, "", nil
}

// needKeepassKey unlocks the KeePass database before a command that reads or writes it: with
// the passphrase from the secret the config names as keepass.key, else asked for on the
// terminal. The database is decrypted right away, so that a wrong passphrase stops the command
// before a flow starts, and kept as o.keepass: with all, every entry; else only those that
// keepass sources of the config name. cfg may be nil.
func (o *opts) needKeepassKey(ctx context.Context, cfg *config.Config, all bool, stderr io.Writer) error {
	if k := o.keepass; k != nil {
		if !all || k.Only == nil {
			return nil
		}
		// Unlocked for the config's entries only (the master key behind otp_key, say): open
		// it again, with the same passphrase, for all of them.
		full := &secret.Keepass{File: k.File, KeyFile: k.KeyFile, Passphrase: k.Passphrase}
		if err := full.Open(); err != nil {
			return err
		}
		o.keepass = full
		return nil
	}
	file, keyFile := cfg.KeepassFiles()
	if _, err := os.Stat(file); errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("there is no KeePass database %s yet: create one with `autoflow keepass init`", file)
	}
	pw, src, note, err := readConfiguredKeepassKey(ctx, cfg)
	if err != nil {
		return err
	}
	if pw == nil {
		if note != "" {
			fmt.Fprintln(stderr, "🟡", note)
		}
		if pw, err = askKeepassKey("passphrase of the KeePass database " + file); err != nil {
			return err
		}
		if pw == nil {
			return fmt.Errorf("the KeePass database %s needs its passphrase: name the secret that holds it as keepass.key, or run in a terminal to be asked for it", file)
		}
		src = "the terminal"
	}
	k := &secret.Keepass{File: file, KeyFile: keyFile, Passphrase: pw}
	if !all {
		k.Only = keepassEntries(cfg)
	}
	if err := k.Open(); err != nil {
		secret.Wipe(pw)
		return fmt.Errorf("%s: %w", src, err)
	}
	o.keepass, o.keepassSrc = k, src
	return nil
}

// keepassConfig loads the config for its keepass block. A config that is there but cannot be
// loaded is an error: falling back to the default database would act on another file than the
// one it names.
func keepassConfig(path string) (*config.Config, error) {
	if _, err := os.Stat(path); err != nil {
		if path == config.DefaultPath() {
			return nil, nil
		}
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	return loadLinted(path)
}

// keepassEntries returns the entries that keepass sources of the config name.
func keepassEntries(cfg *config.Config) map[string]bool {
	m := map[string]bool{}
	if cfg != nil {
		for _, s := range cfg.Secrets {
			if s.Keepass != nil {
				m[s.Keepass.Entry] = true
			}
		}
	}
	return m
}

// usesKeepass reports whether one of the secrets (expanded) is a keepass source.
func usesKeepass(cfg *config.Config, secrets []string) bool {
	for _, n := range secrets {
		if cfg.Secrets[n].Keepass != nil {
			return true
		}
	}
	return false
}

func keepassInit(ctx context.Context, o *opts, stderr io.Writer) int {
	cfg, err := keepassConfig(o.config)
	if err != nil {
		fmt.Fprintln(stderr, "❌", err)
		return exitUsage
	}
	file, keyFile := cfg.KeepassFiles()
	if _, err := os.Stat(file); err == nil {
		fmt.Fprintf(stderr, "❌ there already is a file %s; nothing was changed\n", file)
		return exitFailed
	}
	if keyFile != "" {
		// Before the passphrase is typed twice.
		if _, err := os.Stat(keyFile); err != nil {
			fmt.Fprintf(stderr, "❌ the key file keepass.key_file names: %v\n", err)
			return exitUsage
		}
	}
	pw, src, note, err := readConfiguredKeepassKey(ctx, cfg)
	if err != nil {
		fmt.Fprintln(stderr, "❌", err)
		return exitUsage
	}
	if pw == nil {
		if note != "" {
			fmt.Fprintln(stderr, "🟡", note)
		}
		// Nothing can confirm a mistyped passphrase later: it would lock the database for good.
		if pw, err = askKeepassKey("passphrase for the new KeePass database " + file); err == nil && pw != nil {
			var again []byte
			again, err = askKeepassKey("once more")
			if err == nil && !bytes.Equal(pw, again) {
				err = errors.New("the two entries are not the same; nothing was created")
			}
			secret.Wipe(again)
		}
		switch {
		case err != nil:
			secret.Wipe(pw)
			fmt.Fprintln(stderr, "❌", err)
			return exitUsage
		case pw == nil:
			fmt.Fprintln(stderr, "❌ a new KeePass database needs a passphrase: run autoflow keepass init in a terminal, or name the secret that holds it as keepass.key")
			return exitUsage
		case len(pw) == 0:
			fmt.Fprintln(stderr, "❌ the passphrase must not be empty")
			return exitUsage
		}
		src = "the terminal"
	}
	defer secret.Wipe(pw)
	if err := (&secret.Keepass{File: file, KeyFile: keyFile, Passphrase: pw}).Create(ctx); err != nil {
		fmt.Fprintln(stderr, "❌", err)
		return exitFailed
	}
	with := ""
	if keyFile != "" {
		with = " and the key file " + keyFile
	}
	fmt.Fprintf(stderr, "✅ created the KeePass database %s (KDBX 4, Argon2d; passphrase from %s%s)\n", file, src, with)
	if src == "the terminal" {
		fmt.Fprintln(stderr, "💡 to run flows without being asked, keep the passphrase in a keychain item and name that secret as keepass.key")
	}
	return exitOK
}

func keepassSet(ctx context.Context, entry, field string, o *opts, stderr io.Writer) int {
	cfg, err := keepassConfig(o.config)
	if err == nil {
		err = o.needKeepassKey(ctx, cfg, true, stderr)
	}
	if err != nil {
		fmt.Fprintln(stderr, "❌", err)
		return exitUsage
	}
	what := "the password"
	if field != "" {
		what = "the " + field + " field"
	}
	v, err := readNewValue(fmt.Sprintf("Value of %s of %s", what, entry), stderr)
	if err != nil {
		fmt.Fprintln(stderr, "❌", err)
		return exitUsage
	}
	defer secret.Wipe(v)
	var c secret.KeepassChange
	if field == "" || field == "Password" {
		pw := string(v)
		c.Password = &pw
	} else {
		c.Fields = map[string]string{field: string(v)}
	}
	err = o.keepass.Update(ctx, func(ed *secret.KeepassEditor) error {
		_, err := ed.Set(entry, c, o.force)
		return err
	})
	if err != nil {
		fmt.Fprintln(stderr, "❌", err)
		if !o.force && strings.Contains(err.Error(), "already has an entry") {
			fmt.Fprintln(stderr, "💡 --force changes it; its earlier state goes into its history and its other fields stay as they are")
		}
		return exitFailed
	}
	fmt.Fprintf(stderr, "✅ wrote %s of KeePass entry %s\n", what, entry)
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

func keepassExport(ctx context.Context, a *app, names []string, all bool, prefix string) int {
	o, stderr := a.o, a.stderr
	cfg, err := keepassConfig(o.config)
	if err == nil {
		err = o.needKeepassKey(ctx, cfg, true, stderr)
	}
	if err != nil {
		fmt.Fprintln(stderr, "❌", err)
		return exitUsage
	}
	var key *secret.MasterKey
	if !o.plain {
		// The key of autoflow's own store, which is where the export is meant to go.
		store, err := a.otpStore(ctx, keyAlways)
		if err != nil {
			fmt.Fprintln(stderr, "💡 --plain writes the secrets in the clear, without the master key")
			return exitUsage // otpStore reported why
		}
		if key = store.Key; key == nil {
			fmt.Fprintln(stderr, "❌ encrypting the export needs the OTP master key: set AUTOFLOW_OTP_KEY, name its secret as otp_key, or run in a terminal; --plain writes the secrets in the clear")
			return exitUsage
		}
	}
	e, notes, err := o.keepass.Export(names, all, prefix, key)
	if err != nil {
		fmt.Fprintln(stderr, "❌", err)
		return exitFailed
	}
	if all && len(e.Passwords) == 0 && len(e.OTP) == 0 {
		fmt.Fprintf(stderr, "🟡 no entry under the prefix %q has a password or an OTP seed: the export is empty\n", prefix)
	}
	for _, n := range notes {
		mark := "🟡"
		if strings.HasPrefix(n.Note, "skipped") {
			mark = "⏩"
		}
		fmt.Fprintf(stderr, "%s KeePass entry %s: %s\n", mark, n.Path, n.Note)
	}
	return writeExport(e, o, a.stdout, stderr)
}

// keepassPlan is one entry keepass import writes.
type keepassPlan struct {
	change secret.KeepassChange
	from   []string // what it is made of, for the log: "Password", "UserName", "otp"...
}

func keepassImport(ctx context.Context, a *app, names []string, all bool, prefix string, fromSecrets []string) int {
	o, stderr := a.o, a.stderr
	plan := map[string]*keepassPlan{}
	entry := func(name string) *keepassPlan {
		if plan[name] == nil {
			plan[name] = &keepassPlan{change: secret.KeepassChange{Fields: map[string]string{}}}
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
		var err error
		if cfg, err = keepassConfig(o.config); err != nil {
			fmt.Fprintln(stderr, "❌", err)
			return exitUsage
		}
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
			e.from = append(e.from, "Password")
			for k, v := range map[string]string{"UserName": p.User, "URL": p.URL} {
				if v != "" {
					e.change.Fields[k] = v
					e.from = append(e.from, k)
				}
			}
		}
		for _, x := range exp.OTP {
			e := entry(prefix + x.Name)
			e.change.Fields["otp"] = x.URI
			e.from = append(e.from, "otp")
		}
	}
	type copySecret struct{ secret, entry, field string }
	var copies []copySecret
	for _, spec := range fromSecrets {
		sname, target, ok := strings.Cut(spec, "=")
		ename, field, _ := strings.Cut(target, "#")
		s, defined := cfg.Secrets[sname]
		switch src := s.Source(); {
		case !ok || sname == "" || ename == "" || strings.Contains(target, "#") && field == "":
			fmt.Fprintf(stderr, "❌ --secret %q: write it as <secret>=<entry>[#<field>]\n", spec)
			return exitUsage
		case !defined:
			fmt.Fprintf(stderr, "❌ --secret %s: the config has no secret %q\n", spec, sname)
			return exitUsage
		case src != "keychain" && src != "command" && src != "env":
			fmt.Fprintf(stderr, "❌ --secret %s: %q is a %s source; only keychain, command and env sources hold a value to copy\n", spec, sname, src)
			return exitUsage
		}
		if field == "" {
			field = "Password"
		}
		e := entry(ename)
		if slices.Contains(e.from, field) || slices.ContainsFunc(e.from, func(f string) bool { return strings.HasPrefix(f, field+" from ") }) {
			fmt.Fprintf(stderr, "❌ --secret %s: KeePass entry %s already gets its %s from another source\n", spec, ename, field)
			return exitUsage
		}
		e.from = append(e.from, field+" from secret "+sname)
		copies = append(copies, copySecret{sname, ename, field})
	}
	res := secret.NewResolver(cfgSecrets(cfg))
	for _, c := range copies {
		e := plan[c.entry]
		var v []byte
		if !o.dryRun {
			var err error
			if v, err = res.Resolve(ctx, c.secret); err != nil {
				fmt.Fprintf(stderr, "❌ --secret %s=%s: %v\n", c.secret, c.entry, err)
				return exitFailed
			}
		}
		if c.field == "Password" {
			pw := string(v)
			e.change.Password = &pw
		} else {
			e.change.Fields[c.field] = string(v)
		}
		secret.Wipe(v)
	}

	if err := o.needKeepassKey(ctx, cfg, true, stderr); err != nil {
		fmt.Fprintln(stderr, "❌", err)
		return exitUsage
	}
	existing, err := o.keepass.Names()
	if err != nil {
		fmt.Fprintln(stderr, "❌", err)
		return exitFailed
	}
	has := map[string]bool{}
	for _, n := range existing {
		has[n] = true
	}
	entries := make([]string, 0, len(plan))
	for n := range plan {
		entries = append(entries, n)
	}
	sort.Strings(entries)
	var write []string
	skipped := 0
	desc := map[string]string{}
	for _, n := range entries {
		parts := append([]string{}, plan[n].from...)
		sort.Strings(parts)
		desc[n] = strings.Join(parts, ", ")
		switch {
		case has[n] && !o.force:
			fmt.Fprintf(stderr, "⏩ KeePass entry %s exists; skipped (--force changes its %s)\n", n, desc[n])
			skipped++
		case o.dryRun:
			fmt.Fprintf(stderr, "📝 would write KeePass entry %s: %s\n", n, desc[n])
			write = append(write, n)
		default:
			write = append(write, n)
		}
	}
	if !o.dryRun && len(write) > 0 {
		err := o.keepass.Update(ctx, func(ed *secret.KeepassEditor) error {
			for _, n := range write {
				if _, err := ed.Set(n, plan[n].change, o.force); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			fmt.Fprintln(stderr, "❌", err, "(nothing was written)")
			return exitFailed
		}
		for _, n := range write {
			fmt.Fprintf(stderr, "✅ wrote KeePass entry %s: %s\n", n, desc[n])
		}
	}
	verb := "written"
	if o.dryRun {
		verb = "to write"
	}
	fmt.Fprintf(stderr, "📊 %d %s, %d skipped\n", len(write), verb, skipped)
	return exitOK
}

// cfgSecrets is cfg.Secrets, or none when there is no config.
func cfgSecrets(cfg *config.Config) map[string]config.Secret {
	if cfg == nil {
		return nil
	}
	return cfg.Secrets
}
