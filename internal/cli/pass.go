package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	"github.com/fqix/autoflow/internal/secret"
	"github.com/fqix/autoflow/internal/term"
)

const passLong = `Manage passwords in the OS secret store, next to the OTP accounts: a password and an OTP
account with the same name are one login. Use an entry in a flow with
secrets: {x: {pass: {name: <name>}}}, and its user name with {{.pass.<name>.user}} in templates.

A password is only ever stored encrypted with the master key of the OTP accounts (see
autoflow otp key). A store without a master key takes no password: run autoflow otp key new
and autoflow otp key migrate first.

AUTOFLOW_STORE_FILE=<file> keeps the passwords and the OTP accounts in that file instead of
the OS secret store (see autoflow otp --help).`

// passStdin is the input for pass add and pass import -; replaceable in tests.
var passStdin = os.Stdin

const (
	passGenDefault = 24
	passGenMin     = 8
	passGenMax     = 128
	// maxImport bounds the size of an export file read by pass import.
	maxImport = 16 << 20
)

func newPassCmd(a *app) *cobra.Command {
	c := &cobra.Command{
		Use:   "pass",
		Short: "manage passwords in the OS secret store; export / import passwords and OTP accounts",
		Long:  passLong,
	}
	group(a, c)
	a.keychainFlag(c)
	c.AddCommand(newPassAddCmd(a), newPassGenCmd(a), newPassListCmd(a), newPassShowCmd(a), newPassEditCmd(a),
		newPassRmCmd(a), newPassExportCmd(a), newPassImportCmd(a))
	return c
}

// passStore returns the password store, after asking for the master key if it is needed.
func (a *app) passStore(ctx context.Context, key int) (secret.PassStore, secret.OTPStore, error) {
	otp, err := a.otpStore(ctx, key)
	return secret.PassStore(otp), otp, err
}

// loginFlags declares the options that describe a login.
func (a *app) loginFlags(c *cobra.Command) {
	c.Flags().StringVar(&a.o.user, "user", "", "user name of the login")
	c.Flags().StringVar(&a.o.url, "url", "", "URL of the login")
	noFileCompletion(c, "user", "url")
}

func newPassAddCmd(a *app) *cobra.Command {
	c := &cobra.Command{
		Use:   "add <name>",
		Short: "store a password",
		Long: `Store a password. It is asked for twice on the terminal (hidden: a * shows for each
character), or read from a pipe; it is never taken from the command line.`,
		Example: `  autoflow pass add teleport --user alice --url https://tp.example.com
  pbpaste | autoflow pass add teleport --user alice`,
		Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			ctx := context.Background()
			store, _, err := a.passStore(ctx, keyToWrite)
			if err != nil {
				return err
			}
			return exit(passAdd(ctx, store, args[0], false, a.o, a.stdout, a.stderr))
		},
	}
	a.loginFlags(c)
	c.Flags().BoolVar(&a.o.force, "force", false, "replace an existing password")
	return c
}

func newPassGenCmd(a *app) *cobra.Command {
	c := &cobra.Command{
		Use:   "gen <name>",
		Short: "store a random password and print it once",
		Long: `Store a random password and print it on stdout, where nothing else is written. It has at
least one character of every class in use: lower case, upper case, digits and, unless
--no-symbols, symbols.`,
		Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			ctx := context.Background()
			store, _, err := a.passStore(ctx, keyToWrite)
			if err != nil {
				return err
			}
			return exit(passAdd(ctx, store, args[0], true, a.o, a.stdout, a.stderr))
		},
	}
	a.loginFlags(c)
	c.Flags().BoolVar(&a.o.force, "force", false, "replace an existing password")
	c.Flags().IntVar(&a.o.length, "length", passGenDefault, fmt.Sprintf("number of characters, %d to %d", passGenMin, passGenMax))
	c.Flags().BoolVar(&a.o.noSymbols, "no-symbols", false, "letters and digits only")
	_ = c.RegisterFlagCompletionFunc("length", cobra.NoFileCompletions)
	return c
}

func newPassListCmd(a *app) *cobra.Command {
	c := &cobra.Command{
		Use:     "list",
		Aliases: []string{"ls"},
		Short:   "list logins: name, user, URL, and whether a password and an OTP account are stored",
		Args:    cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			ctx := context.Background()
			store, otp, err := a.passStore(ctx, keyIfProtected)
			if err != nil {
				return err
			}
			return exit(passList(ctx, store, otp, a.o, a.stdout, a.stderr))
		},
	}
	c.Flags().BoolVar(&a.o.json, "json", false, "print JSON")
	return c
}

func newPassShowCmd(a *app) *cobra.Command {
	return &cobra.Command{
		Use:   "show <name>",
		Short: "print the password on stdout",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			ctx := context.Background()
			store, _, err := a.passStore(ctx, keyIfProtected)
			if err != nil {
				return err
			}
			pw, err := store.Get(ctx, args[0])
			if err != nil {
				fmt.Fprintln(a.stderr, "❌", err)
				return exit(passErrCode(err))
			}
			defer secret.Wipe(pw)
			_, _ = a.stdout.Write(append(pw, '\n'))
			return nil
		},
	}
}

func newPassEditCmd(a *app) *cobra.Command {
	c := &cobra.Command{
		Use:   "edit <name>",
		Short: "change the user name or URL and keep the password",
		Long:  "Change the user name or the URL of a login and keep its password. An empty value clears the field.",
		Args:  cobra.ExactArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			name, user, url := args[0], c.Flags().Changed("user"), c.Flags().Changed("url")
			if !user && !url {
				fmt.Fprintln(a.stderr, "❌ nothing to change: give --user and / or --url (an empty value clears it)")
				return exit(exitUsage)
			}
			ctx := context.Background()
			store, _, err := a.passStore(ctx, keyIfProtected)
			if err != nil {
				return err
			}
			m, err := store.Meta(ctx, name)
			if err != nil {
				fmt.Fprintln(a.stderr, "❌", err)
				return exit(passErrCode(err))
			}
			if user {
				m.User = a.o.user
			}
			if url {
				m.URL = a.o.url
			}
			if err := store.SetMeta(ctx, name, m); err != nil {
				fmt.Fprintln(a.stderr, "❌", err)
				return exit(passErrCode(err))
			}
			fmt.Fprintf(a.stdout, "✅ updated %s (user %s, URL %s)\n", name, orDash(m.User), orDash(m.URL))
			return nil
		},
	}
	a.loginFlags(c)
	return c
}

func newPassRmCmd(a *app) *cobra.Command {
	c := &cobra.Command{
		Use:     "rm <name>",
		Aliases: []string{"delete"},
		Short:   "delete the password (irreversible); the OTP account of the same name stays",
		Args:    cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			ctx := context.Background()
			store, _, err := a.passStore(ctx, keyIfProtected)
			if err != nil {
				return err
			}
			if !a.o.yes {
				fmt.Fprintf(a.stderr, "❌ deleting cannot be undone (unless you have an export); add --yes to delete the password of %s\n", args[0])
				return exit(exitUsage)
			}
			if err := store.Delete(ctx, args[0]); err != nil {
				fmt.Fprintln(a.stderr, "❌", err)
				return exit(passErrCode(err))
			}
			fmt.Fprintf(a.stdout, "🧹 deleted the password of %s\n", args[0])
			return nil
		},
	}
	c.Flags().BoolVar(&a.o.yes, "yes", false, "confirm the deletion")
	return c
}

func newPassExportCmd(a *app) *cobra.Command {
	c := &cobra.Command{
		Use:   "export [name ...]",
		Short: "write the passwords and OTP accounts as JSON",
		Long: `Write the passwords and OTP accounts, all of them or those named, as JSON: on stdout, or
with --out into a new file that only you can read. The secrets stay encrypted, exactly as
they are stored, so the export can only be imported with the same master key. --plain
decrypts them: treat that output like the passwords themselves.`,
		Example: `  autoflow pass export --out ~/autoflow-backup.json
  autoflow pass export teleport --plain`,
		RunE: func(_ *cobra.Command, names []string) error {
			ctx := context.Background()
			_, otp, err := a.passStore(ctx, keyIfProtected)
			if err != nil {
				return err
			}
			return exit(passExport(ctx, otp, names, a.o, a.stdout, a.stderr))
		},
	}
	c.Flags().BoolVar(&a.o.plain, "plain", false, "write the secrets in the clear")
	c.Flags().StringVar(&a.o.out, "out", "", "write to this new file (mode 0600) instead of stdout")
	c.Flags().BoolVar(&a.o.force, "force", false, "replace the file given with --out")
	return c
}

func newPassImportCmd(a *app) *cobra.Command {
	c := &cobra.Command{
		Use:   "import <file|->",
		Short: "read an export",
		Long: `Read an export written by autoflow pass export, from a file or (-) from stdin. What is
stored already is kept unless --force. Encrypted values need the master key they were
exported with; either way everything is stored under this store's own key.`,
		Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			ctx := context.Background()
			_, otp, err := a.passStore(ctx, a.writeKey())
			if err != nil {
				return err
			}
			return exit(passImport(ctx, otp, args[0], a.o, a.stdout, a.stderr))
		},
	}
	c.Flags().BoolVar(&a.o.dryRun, "dry-run", false, "show what would be imported")
	c.Flags().BoolVar(&a.o.force, "force", false, "replace what is stored already")
	return c
}

// passErrCode maps a missing entry, a store without a master key and a missing or wrong
// master key to a usage error.
func passErrCode(err error) int {
	if errors.Is(err, secret.ErrPassNotFound) || errors.Is(err, secret.ErrPassNeedsKey) || otpErrCode(err) == exitUsage {
		return exitUsage
	}
	return exitFailed
}

// passAdd is `pass add` and, with gen, `pass gen`.
func passAdd(ctx context.Context, store secret.PassStore, name string, gen bool, o *opts, stdout, stderr io.Writer) int {
	if !secret.ValidPassName(name) {
		fmt.Fprintf(stderr, "❌ invalid name %q: start with a letter; use letters, digits, '.', '_' and '-'\n", name)
		return exitUsage
	}
	var pw []byte
	var err error
	if gen {
		pw, err = genPassword(o.length, !o.noSymbols)
	} else {
		pw, err = readNewPassword(name, stderr)
	}
	defer secret.Wipe(pw)
	if err != nil {
		fmt.Fprintln(stderr, "❌", err)
		return exitUsage
	}
	if err := secret.CheckPassword(pw); err != nil {
		fmt.Fprintln(stderr, "❌", err)
		return exitUsage
	}
	m := secret.PassMeta{Name: name, User: o.user, URL: o.url}
	if err := store.Add(ctx, name, pw, m, o.force); err != nil {
		fmt.Fprintln(stderr, "❌", err)
		return passErrCode(err)
	}
	back, err := store.Get(ctx, name)
	same := bytes.Equal(back, pw)
	secret.Wipe(back)
	switch {
	case err != nil:
		fmt.Fprintln(stderr, "🟡 saved, but reading it back failed:", err)
		return exitFailed
	case !same:
		fmt.Fprintln(stderr, "🟡 saved, but the secret store returns another value than the one given")
		return exitFailed
	}
	// The messages go to stderr: stdout carries nothing but a generated password.
	fmt.Fprintf(stderr, "✅ saved the password of %s (user %s, URL %s) to the secret store, service=%s\n",
		name, orDash(m.User), orDash(m.URL), secret.PassService)
	if gen {
		_, _ = stdout.Write(append(pw, '\n'))
	}
	return exitOK
}

// readNewPassword reads the password for pass add: twice without echo on a terminal, since
// nothing can confirm a mistyped one later, or one line from a pipe.
func readNewPassword(name string, stderr io.Writer) ([]byte, error) {
	pw, err := term.ReadSecretLine(passStdin, stderr, fmt.Sprintf("Password for %s (hidden): ", name))
	if err != nil {
		secret.Wipe(pw)
		return nil, fmt.Errorf("read the password: %w", err)
	}
	if !term.IsTerminal(passStdin) {
		return pw, nil
	}
	again, err := term.ReadSecretLine(passStdin, stderr, "Once more: ")
	defer secret.Wipe(again)
	if err != nil {
		secret.Wipe(pw)
		return nil, fmt.Errorf("read the password: %w", err)
	}
	if !bytes.Equal(pw, again) {
		secret.Wipe(pw)
		return nil, errors.New("the two entries are not the same; nothing was saved")
	}
	return pw, nil
}

const (
	genLower   = "abcdefghijklmnopqrstuvwxyz"
	genUpper   = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	genDigits  = "0123456789"
	genSymbols = "!@#$%^&*-_=+?"
)

// genPassword returns n random characters with at least one of every class in use.
func genPassword(n int, symbols bool) ([]byte, error) {
	if n < passGenMin || n > passGenMax {
		return nil, fmt.Errorf("--length must be between %d and %d", passGenMin, passGenMax)
	}
	classes := []string{genLower, genUpper, genDigits}
	if symbols {
		classes = append(classes, genSymbols)
	}
	all := strings.Join(classes, "")
	pw := make([]byte, n)
	for {
		for i := range pw {
			k, err := rand.Int(rand.Reader, big.NewInt(int64(len(all))))
			if err != nil {
				return nil, err
			}
			pw[i] = all[k.Int64()]
		}
		ok := true
		for _, c := range classes {
			ok = ok && bytes.ContainsAny(pw, c)
		}
		if ok {
			return pw, nil
		}
	}
}

// passLogin is one row of `pass list`: what is stored under a name.
type passLogin struct {
	Name     string `json:"name"`
	User     string `json:"user,omitempty"`
	URL      string `json:"url,omitempty"`
	Password bool   `json:"password"`
	OTP      bool   `json:"otp"`
}

// passList is `pass list`: the password entries joined with the OTP accounts by name.
func passList(ctx context.Context, store secret.PassStore, otp secret.OTPStore, o *opts, stdout, stderr io.Writer) int {
	entries, err := store.List(ctx)
	if err != nil {
		fmt.Fprintln(stderr, "❌", err)
		return passErrCode(err)
	}
	accounts, err := otp.List(ctx)
	if err != nil {
		fmt.Fprintln(stderr, "❌", err)
		return passErrCode(err)
	}
	byName := map[string]*passLogin{}
	for _, m := range entries {
		byName[m.Name] = &passLogin{Name: m.Name, User: m.User, URL: m.URL, Password: true}
	}
	for _, m := range accounts {
		l, ok := byName[m.Name]
		if !ok {
			l = &passLogin{Name: m.Name}
			byName[m.Name] = l
		}
		l.OTP = true
	}
	list := make([]passLogin, 0, len(byName))
	for _, l := range byName {
		list = append(list, *l)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
	if o.json {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(list)
		return exitOK
	}
	if len(list) == 0 {
		fmt.Fprintln(stdout, "⏩ nothing stored yet (autoflow pass add <name>, autoflow otp add <name>)")
		return exitOK
	}
	yes := func(b bool) string {
		if b {
			return "yes"
		}
		return "-"
	}
	rows := make([][]string, 0, len(list))
	for _, l := range list {
		rows = append(rows, []string{l.Name, orDash(l.User), orDash(l.URL), yes(l.Password), yes(l.OTP)})
	}
	term.WriteTable(stdout, []string{"Name", "User", "URL", "Password", "OTP"}, rows)
	return exitOK
}

// passExport is `pass export`.
func passExport(ctx context.Context, store secret.OTPStore, names []string, o *opts, stdout, stderr io.Writer) int {
	e, err := store.Export(ctx, names, o.plain)
	if err != nil {
		fmt.Fprintln(stderr, "❌", err)
		return passErrCode(err)
	}
	return writeExport(e, o, stdout, stderr)
}

// writeExport writes an export as JSON to stdout or, with --out, to a new private file, and
// says what it holds.
func writeExport(e *secret.Export, o *opts, stdout, stderr io.Writer) int {
	var buf bytes.Buffer
	defer func() { secret.Wipe(buf.Bytes()) }()
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	if err := enc.Encode(e); err != nil {
		fmt.Fprintln(stderr, "❌", err)
		return exitFailed
	}
	if o.out == "" {
		_, _ = stdout.Write(buf.Bytes())
	} else if err := writePrivate(o.out, buf.Bytes(), o.force); err != nil {
		fmt.Fprintln(stderr, "❌", err)
		return exitFailed
	}
	where := "stdout"
	if o.out != "" {
		where = o.out
	}
	fmt.Fprintf(stderr, "✅ exported %d password(s) and %d OTP account(s) to %s\n", len(e.Passwords), len(e.OTP), where)
	if o.plain {
		fmt.Fprintln(stderr, "🟡 the export holds every password and OTP seed in the clear: keep it out of backups and shell history, and delete it when done")
	} else {
		fmt.Fprintf(stderr, "🔒 the secrets are encrypted: importing them needs master key %s\n", e.KeyID)
	}
	return exitOK
}

// writePrivate writes data to a new file that only the user can read. An existing file is
// replaced only with overwrite.
func writePrivate(path string, data []byte, overwrite bool) error {
	flags := os.O_WRONLY | os.O_CREATE | os.O_EXCL
	if overwrite {
		flags = os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	}
	f, err := os.OpenFile(path, flags, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%s exists already (use --force to replace it)", path)
		}
		return err
	}
	if err := f.Chmod(0o600); err != nil { // an existing file keeps its mode otherwise
		_ = f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// passImport is `pass import`.
func passImport(ctx context.Context, store secret.OTPStore, src string, o *opts, stdout, stderr io.Writer) int {
	var in io.Reader = passStdin
	if src != "-" {
		f, err := os.Open(src)
		if err != nil {
			fmt.Fprintln(stderr, "❌", err)
			return exitUsage
		}
		defer func() { _ = f.Close() }()
		in = f
	}
	data, err := io.ReadAll(io.LimitReader(in, maxImport+1))
	defer secret.Wipe(data)
	if err != nil {
		fmt.Fprintln(stderr, "❌ read the export:", err)
		return exitFailed
	}
	if len(data) > maxImport {
		fmt.Fprintf(stderr, "❌ the export is larger than %d MiB\n", maxImport>>20)
		return exitUsage
	}
	var e secret.Export
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&e); err != nil {
		// The decoder's message can quote the input, which may hold a password.
		fmt.Fprintln(stderr, "❌ the file is not a valid autoflow export (JSON as written by autoflow pass export)")
		return exitUsage
	}
	changes, err := store.Import(ctx, &e, o.force, o.dryRun)
	if err != nil {
		fmt.Fprintln(stderr, "❌", err)
		if errors.Is(err, secret.ErrExport) {
			return exitUsage
		}
		return passErrCode(err)
	}
	if len(changes) == 0 {
		fmt.Fprintln(stdout, "⏩ the export is empty")
		return exitOK
	}
	failed := 0
	for _, c := range changes {
		what := "OTP account " + c.Name
		if c.Kind == secret.KindPassword {
			what = "password " + c.Name
		}
		switch c.Action {
		case secret.ImportAdded:
			fmt.Fprintln(stdout, "✅ imported", what)
		case secret.ImportReplaced:
			fmt.Fprintln(stdout, "✅ replaced", what)
		case secret.ImportKept:
			fmt.Fprintf(stdout, "⏩ %s is stored already, kept (use --force to replace it)\n", what)
		case secret.ImportPlanned:
			if c.Exists {
				fmt.Fprintln(stdout, "📝 would replace", what)
			} else {
				fmt.Fprintln(stdout, "📝 would import", what)
			}
		default:
			fmt.Fprintf(stdout, "❌ %s: %v\n", what, c.Err)
			failed++
		}
	}
	if o.dryRun {
		fmt.Fprintln(stdout, "(dry-run: nothing was written)")
	}
	if failed > 0 {
		return exitFailed
	}
	return exitOK
}
