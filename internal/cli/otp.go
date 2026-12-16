package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/fqix/autoflow/internal/qr"
	"github.com/fqix/autoflow/internal/secret"
	"github.com/fqix/autoflow/internal/term"
)

// otpStdin is the input for otp add; replaceable in tests.
var otpStdin = os.Stdin

const otpLong = `Manage TOTP accounts in the OS secret store: the macOS keychain, or the Secret Service
(secret-tool) on Linux. Use an account in a flow with  secrets: {x: {otp: {name: <name>}}}.

By default an account is stored as a plain otpauth:// link. A master key (autoflow otp key)
keeps the store encrypted; it is then needed by every otp command and every flow that uses an
account: AUTOFLOW_OTP_KEY=<key>, or AUTOFLOW_OTP_KEY_FILE=<file with mode 0600>; with neither,
the secret that the config (-c) names as otp_key, if it names one; else it is asked for on the
terminal (hidden, gives up after 1 minute). The key is taken out of the environment of
everything autoflow starts.

Where there is no secret store (a container, a server without a desktop session),
AUTOFLOW_STORE_FILE=<file> keeps the accounts and the passwords in that file instead. It only
holds encrypted entries: the first write needs a master key and records it (given none, it
is asked for on the terminal, twice).`

// How a command wants the master key before it touches the store.
const (
	keyAsIs        = iota // whatever was given; the command reports a missing key itself
	keyIfProtected        // ask for it when the accounts are protected
	keyToWrite            // the same, and for a store file that has no key yet: the write records it
	keyAlways             // ask for it even when nothing is protected yet: the command is about the key
)

// otpStore returns the store behind the otp and pass commands. They do not need the config,
// except to learn where the master key is kept (otp_key), so it is loaded leniently here.
func (a *app) otpStore(ctx context.Context, key int) (secret.OTPStore, error) {
	o := a.o
	if o.storeFile != "" && o.keychain != "" {
		fmt.Fprintf(a.stderr, "❌ --keychain cannot be combined with %s: the store file is used instead of a keychain\n", secret.StoreFileEnv)
		return secret.OTPStore{}, exit(exitUsage)
	}
	o.otpCfg, o.otpCfgNote = otpConfig(o.config)
	if key != keyAsIs {
		// Asked for now, before anything is read or written.
		// A store file takes nothing without a key, so a command that writes asks for one.
		always := key == keyAlways || (key == keyToWrite && o.storeFile != "")
		if err := o.needMasterKey(ctx, o.otpCfg, []string{o.keychain}, always, a.stderr); err != nil {
			fmt.Fprintln(a.stderr, "❌", err)
			return secret.OTPStore{}, exit(exitUsage)
		}
	}
	return secret.OTPStore{Run: secret.ExecRunner, Keychain: o.keychain, File: o.storeFile, Key: o.otpKey}, nil
}

// writeKey is how a command that writes entries wants the key: a dry run writes nothing.
func (a *app) writeKey() int {
	if a.o.dryRun {
		return keyIfProtected
	}
	return keyToWrite
}

// keychainFlag declares --keychain for a group of commands.
func (a *app) keychainFlag(c *cobra.Command) {
	c.PersistentFlags().StringVar(&a.o.keychain, "keychain", "", "macOS keychain file (default: login keychain)")
}

func newOTPCmd(a *app) *cobra.Command {
	c := &cobra.Command{Use: "otp", Short: "manage OTP accounts in the OS secret store", Long: otpLong}
	group(a, c)
	a.keychainFlag(c)
	c.AddCommand(newOTPAddCmd(a), newOTPListCmd(a), newOTPCodeCmd(a), newOTPRmCmd(a), newOTPImportCmd(a), newOTPImportCotpCmd(a), newOTPKeyCmd(a))
	return c
}

func (a *app) qrFlag(c *cobra.Command) {
	c.Flags().StringVar(&a.o.qr, "qr", "", "read QR codes from an image path, the clipboard (clipboard) or a screen region (screen)")
}

func newOTPAddCmd(a *app) *cobra.Command {
	o := a.o
	c := &cobra.Command{
		Use:   "add <name>",
		Short: "import an otpauth:// link or Base32 seed",
		Long: `Import an otpauth:// link or a Base32 seed. Without --qr it is asked for on the terminal
(hidden: a * shows for each character), or read from a pipe; it is never taken from the
command line. A Google Authenticator export code (otpauth-migration://) works if it carries
one account. After saving, the current code is shown, to compare with the authenticator app.

--qr <image> decodes a QR code image (macOS: built-in CoreImage; Linux: zbarimg), --qr clipboard
the image on the clipboard, --qr screen a screen region; that capture stays in a private temp
directory and is deleted right after decoding.`,
		Example: `  autoflow otp add teleport --qr screen
  pbpaste | autoflow otp add teleport
  autoflow otp add vpn --issuer VPN --digits 8`,
		Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			ctx := context.Background()
			store, err := a.otpStore(ctx, keyToWrite)
			if err != nil {
				return err
			}
			return exit(otpAdd(ctx, store, args[0], o, a.stdout, a.stderr))
		},
	}
	a.qrFlag(c)
	fs := c.Flags()
	fs.BoolVar(&o.force, "force", false, "replace an existing account")
	fs.StringVar(&o.issuer, "issuer", "", "issuer, for a bare seed")
	fs.StringVar(&o.account, "account", "", "account name, for a bare seed")
	fs.StringVar(&o.algorithm, "algorithm", "", "algorithm, for a bare seed: SHA1, SHA256 or SHA512")
	fs.IntVar(&o.digits, "digits", 0, "digits, for a bare seed")
	fs.IntVar(&o.period, "period", 0, "period in seconds, for a bare seed")
	_ = c.RegisterFlagCompletionFunc("algorithm", cobra.FixedCompletions([]string{"SHA1", "SHA256", "SHA512"}, cobra.ShellCompDirectiveNoFileComp))
	noFileCompletion(c, "issuer", "account", "digits", "period")
	return c
}

func newOTPListCmd(a *app) *cobra.Command {
	o := a.o
	c := &cobra.Command{
		Use:     "list",
		Aliases: []string{"ls"},
		Short:   "list accounts (parameters only, never the seed)",
		Args:    cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			ctx := context.Background()
			store, err := a.otpStore(ctx, keyIfProtected)
			if err != nil {
				return err
			}
			return exit(otpList(ctx, store, o, a.stdout, a.stderr))
		},
	}
	c.Flags().BoolVar(&o.json, "json", false, "print JSON")
	c.Flags().BoolVar(&o.codes, "codes", false, "also show each account's current code and the seconds it stays valid")
	return c
}

func otpList(ctx context.Context, store secret.OTPStore, o *opts, stdout, stderr io.Writer) int {
	list, err := store.List(ctx)
	if err != nil {
		fmt.Fprintln(stderr, "❌", err)
		return otpErrCode(err)
	}
	if o.codes {
		return otpListCodes(ctx, store, list, o.json, stdout, stderr)
	}
	if o.json {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if list == nil {
			list = []secret.OTPMeta{} // print [] rather than null
		}
		_ = enc.Encode(list)
		return exitOK
	}
	if len(list) == 0 {
		fmt.Fprintln(stdout, "⏩ no OTP accounts yet (autoflow otp add <name>)")
		return exitOK
	}
	rows := make([][]string, 0, len(list))
	for _, m := range list {
		rows = append(rows, []string{m.Name, m.Issuer, m.Account, m.Algorithm, fmt.Sprint(m.Digits), fmt.Sprintf("%ds", m.Period)})
	}
	term.WriteTable(stdout, []string{"Name", "Issuer", "Account", "Algorithm", "Digits", "Period"}, rows)
	return exitOK
}

func newOTPCodeCmd(a *app) *cobra.Command {
	return &cobra.Command{
		Use:   "code <name>",
		Short: "print the current code on stdout, the seconds left on stderr",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			ctx := context.Background()
			store, err := a.otpStore(ctx, keyIfProtected)
			if err != nil {
				return err
			}
			code, left, err := store.Code(ctx, args[0], time.Now())
			if err != nil {
				fmt.Fprintln(a.stderr, "❌", err)
				return exit(otpErrCode(err))
			}
			fmt.Fprintln(a.stdout, code)
			fmt.Fprintf(a.stderr, "(%ds left)\n", left)
			return nil
		},
	}
}

func newOTPRmCmd(a *app) *cobra.Command {
	c := &cobra.Command{
		Use:     "rm <name>",
		Aliases: []string{"delete"},
		Short:   "delete an account (irreversible)",
		Args:    cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			ctx := context.Background()
			store, err := a.otpStore(ctx, keyIfProtected)
			if err != nil {
				return err
			}
			if !a.o.yes {
				fmt.Fprintf(a.stderr, "❌ deleting cannot be undone (unless you have another backup); add --yes to delete %s\n", args[0])
				return exit(exitUsage)
			}
			if err := store.Delete(ctx, args[0]); err != nil {
				fmt.Fprintln(a.stderr, "❌", err)
				return exit(otpErrCode(err))
			}
			fmt.Fprintf(a.stdout, "🧹 deleted OTP account %s\n", args[0])
			return nil
		},
	}
	c.Flags().BoolVar(&a.o.yes, "yes", false, "confirm the deletion")
	return c
}

// importFlags declares what the commands that import several accounts share.
func (a *app) importFlags(c *cobra.Command) {
	fs := c.Flags()
	fs.StringVar(&a.o.issuer, "issuer", "", "only accounts whose issuer matches this glob")
	fs.BoolVar(&a.o.dryRun, "dry-run", false, "show what would be imported")
	fs.BoolVar(&a.o.force, "force", false, "replace accounts that are stored already")
	noFileCompletion(c, "issuer")
}

func newOTPImportCmd(a *app) *cobra.Command {
	c := &cobra.Command{
		Use:   "import --qr <image|clipboard|screen>",
		Short: "import every account in QR codes",
		Long: `Import every account in the QR codes: Google Authenticator export codes and plain
otpauth:// codes. Names come from the issuer. An account that is stored already keeps its
name and is left alone unless --force, so importing twice is safe. HOTP and MD5 are skipped.`,
		Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			ctx := context.Background()
			store, err := a.otpStore(ctx, a.writeKey())
			if err != nil {
				return err
			}
			return exit(otpImportQR(ctx, store, a.o, a.stdout, a.stderr))
		},
	}
	a.qrFlag(c)
	_ = c.MarkFlagRequired("qr")
	a.importFlags(c)
	return c
}

func newOTPImportCotpCmd(a *app) *cobra.Command {
	c := &cobra.Command{
		Use:   "import-cotp",
		Short: "import accounts from cotp (its plaintext export stays in memory)",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			ctx := context.Background()
			store, err := a.otpStore(ctx, a.writeKey())
			if err != nil {
				return err
			}
			return exit(otpImportCotp(ctx, store, a.o, a.stdout, a.stderr))
		},
	}
	a.importFlags(c)
	c.Flags().StringVar(&a.o.cotpMaster, "cotp-master", secret.DefaultCotpMasterService, "secret store service holding the cotp master password")
	noFileCompletion(c, "cotp-master")
	return c
}

// otpListCodes is `otp list --codes`: the list plus every account's current code. Unlike
// the plain list it reads each seed from the secret store. An account whose code cannot be
// computed is still listed (with "-") and makes the command exit 1.
func otpListCodes(ctx context.Context, store secret.OTPStore, list []secret.OTPMeta, asJSON bool, stdout, stderr io.Writer) int {
	type entry struct {
		secret.OTPMeta
		Code string `json:"code,omitempty"`
		Left int    `json:"left,omitempty"` // seconds the code stays valid
	}
	// Read every seed first and only then look at the clock: reading can take long (macOS may
	// ask for permission per item), and codes computed before that could be expired when shown.
	keys := make([]secret.OTPKey, len(list))
	errs := make([]error, len(list))
	for i, m := range list {
		keys[i], errs[i] = store.Get(ctx, m.Name)
	}
	defer func() {
		for _, k := range keys {
			secret.Wipe(k.Secret)
		}
	}()
	now := time.Now() // one instant for every row
	entries := make([]entry, 0, len(list))
	failed := false
	for i, m := range list {
		e := entry{OTPMeta: m}
		err := errs[i]
		if err == nil {
			// The listed parameters are kept in the clear next to each value; the ones read
			// with the seed are authoritative (and, with a master key, authenticated).
			if got := keys[i].Meta(); got.Issuer != m.Issuer || got.Account != m.Account || got.Algorithm != m.Algorithm || got.Digits != m.Digits || got.Period != m.Period {
				fmt.Fprintf(stderr, "🟡 %s: the parameters stored next to the account differ from the account itself; showing the account's\n", m.Name)
				e.Issuer, e.Account, e.Algorithm, e.Digits, e.Period = got.Issuer, got.Account, got.Algorithm, got.Digits, got.Period
			}
			e.Code, e.Left, err = keys[i].CodeAt(now)
		}
		if err != nil {
			e.Code, e.Left = "", 0
			fmt.Fprintf(stderr, "🟡 %s: %v\n", m.Name, err)
			failed = true
		}
		entries = append(entries, e)
	}
	switch {
	case asJSON:
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(entries)
	case len(entries) == 0:
		fmt.Fprintln(stdout, "⏩ no OTP accounts yet (autoflow otp add <name>)")
	default:
		rows := make([][]string, 0, len(entries))
		for _, e := range entries {
			code, left := "-", "-"
			if e.Code != "" {
				code, left = e.Code, fmt.Sprintf("%ds", e.Left)
			}
			rows = append(rows, []string{e.Name, code, left, e.Issuer, e.Account, e.Algorithm, fmt.Sprint(e.Digits), fmt.Sprintf("%ds", e.Period)})
		}
		term.WriteTable(stdout, []string{"Name", "Code", "Left", "Issuer", "Account", "Algorithm", "Digits", "Period"}, rows)
	}
	if failed {
		return exitFailed
	}
	return exitOK
}

// otpErrCode maps a missing account and a missing or wrong master key to a usage error.
func otpErrCode(err error) int {
	if errors.Is(err, secret.ErrOTPNotFound) || otpKeyErr(err) {
		return exitUsage
	}
	return exitFailed
}

func otpAdd(ctx context.Context, store secret.OTPStore, name string, o *opts, stdout, stderr io.Writer) int {
	if !secret.ValidOTPName(name) {
		fmt.Fprintf(stderr, "❌ invalid name %q: start with a letter; use letters, digits, '.', '_' and '-'\n", name)
		return exitUsage
	}
	var raw []byte
	var err error
	if o.qr != "" {
		raw, err = qr.NewDecoder(secret.ExecRunner).OTPAuth(ctx, o.qr)
	} else {
		raw, err = term.ReadSecretLine(otpStdin, stderr, "Paste an otpauth:// link or Base32 seed (hidden), then press Enter: ")
	}
	defer secret.Wipe(raw)
	if err != nil {
		fmt.Fprintln(stderr, "❌ read input:", err)
		return exitUsage
	}
	migration := secret.IsOTPMigration(raw)
	if (migration || bytes.HasPrefix(bytes.ToLower(bytes.TrimSpace(raw)), []byte("otpauth://"))) &&
		(o.issuer != "" || o.account != "" || o.algorithm != "" || o.digits != 0 || o.period != 0) {
		fmt.Fprintln(stderr, "❌ --issuer / --account / --algorithm / --digits / --period only apply to a bare Base32 seed; an otpauth:// link already carries them")
		return exitUsage
	}
	var k secret.OTPKey
	if migration {
		k, err = otpSingleMigration(raw)
	} else {
		k, err = secret.ParseOTPInput(raw, secret.OTPKey{Issuer: o.issuer, Account: o.account, Algorithm: o.algorithm, Digits: o.digits, Period: o.period})
	}
	if err != nil {
		fmt.Fprintln(stderr, "❌", err)
		return exitUsage
	}
	defer secret.Wipe(k.Secret)
	if err := store.Add(ctx, name, k, o.force); err != nil {
		fmt.Fprintln(stderr, "❌", err)
		return otpErrCode(err)
	}
	code, left, err := store.Code(ctx, name, time.Now())
	if err != nil {
		fmt.Fprintln(stderr, "🟡 saved, but reading it back failed:", err)
		return exitFailed
	}
	fmt.Fprintf(stdout, "✅ saved %s (%s / %s, %s, %d digits, %ds) to the secret store, service=%s\n",
		name, orDash(k.Issuer), orDash(k.Account), k.Algorithm, k.Digits, k.Period, secret.OTPService)
	fmt.Fprintf(stdout, "🔍 current code %s (%ds left): compare it with your authenticator app\n", code, left)
	return exitOK
}

var slugRe = regexp.MustCompile(`[^a-z0-9]+`)

func slug(s string) string {
	s = strings.Trim(slugRe.ReplaceAllString(strings.ToLower(s), "-"), "-")
	if s == "" || s[0] < 'a' || s[0] > 'z' {
		s = "otp-" + s
	}
	return strings.TrimSuffix(s, "-")
}

// otpImportCotp exports cotp's accounts as otpauth:// URIs straight into memory
// (cotp export --path /dev/stdout) and stores them in the keychain.
func otpImportCotp(ctx context.Context, store secret.OTPStore, o *opts, stdout, stderr io.Writer) int {
	master, err := secret.Keyring{Run: secret.ExecRunner}.Get(ctx, o.cotpMaster, "")
	if err != nil {
		fmt.Fprintf(stderr, "❌ read the cotp master password (service=%s): %v\n", o.cotpMaster, err)
		return exitFailed
	}
	// Copy before wiping: TrimRight returns a sub-slice of master, so appending to it
	// directly would share memory and Wipe(master) would zero the password we send.
	stdin := append(append([]byte(nil), bytes.TrimRight(master, "\r\n")...), '\n')
	secret.Wipe(master)
	out, err := secret.ExecRunner(ctx, stdin, "cotp", "--password-stdin", "export", "--otp-uri", "--path", "/dev/stdout")
	secret.Wipe(stdin)
	if err != nil {
		fmt.Fprintln(stderr, "❌ cotp export:", err)
		return exitFailed
	}
	defer secret.Wipe(out)
	start := bytes.IndexByte(out, '{')
	if start < 0 {
		fmt.Fprintln(stderr, "❌ no JSON in the cotp export output")
		return exitFailed
	}
	var doc struct {
		Items []string `json:"items"`
	}
	if err := json.NewDecoder(bytes.NewReader(out[start:])).Decode(&doc); err != nil {
		fmt.Fprintln(stderr, "❌ cannot parse the cotp export output (content not shown)")
		return exitFailed
	}
	var keys []secret.OTPKey
	for i, u := range doc.Items {
		k, err := secret.ParseOTPURI(u)
		doc.Items[i] = ""
		if err != nil {
			fmt.Fprintf(stderr, "🟡 skipping account %d: %v\n", i+1, err)
			continue
		}
		keys = append(keys, k)
	}
	return otpImportKeys(ctx, store, keys, "cotp accounts", o, stdout, stderr)
}

// otpSingleMigration returns the account of a Google Authenticator export code that carries
// exactly one, for `otp add <name>`.
func otpSingleMigration(raw []byte) (secret.OTPKey, error) {
	m, err := secret.ParseOTPMigration(raw)
	if err != nil {
		return secret.OTPKey{}, err
	}
	switch n := len(m.Keys) + len(m.Skipped); {
	case n != 1:
		m.Wipe()
		return secret.OTPKey{}, fmt.Errorf("this Google Authenticator export code carries %d accounts; import them all with `autoflow otp import --qr <image|clipboard|screen>`", n)
	case len(m.Keys) == 0:
		return secret.OTPKey{}, errors.New(m.Skipped[0])
	}
	return m.Keys[0], nil
}

// otpImportQR is `otp import --qr`: every account in the QR codes of one image, both plain
// otpauth:// codes and Google Authenticator export codes.
func otpImportQR(ctx context.Context, store secret.OTPStore, o *opts, stdout, stderr io.Writer) int {
	links, err := qr.NewDecoder(secret.ExecRunner).OTPLinks(ctx, o.qr)
	if err != nil {
		fmt.Fprintln(stderr, "❌ read input:", err)
		return exitUsage
	}
	var keys []secret.OTPKey
	broken := false
	for i, link := range links {
		if secret.IsOTPMigration(link) {
			m, err := secret.ParseOTPMigration(link)
			if err != nil {
				fmt.Fprintf(stderr, "❌ QR code %d: %v\n", i+1, err)
				broken = true
			}
			for _, line := range m.Skipped {
				fmt.Fprintln(stderr, "🟡 skipping", line)
			}
			if m.BatchSize > 1 && m.BatchIndex >= 0 && m.BatchIndex < m.BatchSize {
				fmt.Fprintf(stderr, "💡 this is export code %d of %d: import the other codes the same way\n", m.BatchIndex+1, m.BatchSize)
			}
			keys = append(keys, m.Keys...)
		} else if k, err := secret.ParseOTPURI(string(link)); err != nil {
			fmt.Fprintf(stderr, "❌ QR code %d: %v\n", i+1, err)
			broken = true
		} else {
			keys = append(keys, k)
		}
		secret.Wipe(link)
	}
	code := otpImportKeys(ctx, store, keys, "accounts in the QR code", o, stdout, stderr)
	if broken && code == exitOK {
		return exitFailed
	}
	return code
}

// otpImportKeys names a batch of accounts and stores them; import-cotp and import --qr share
// it. It owns keys and wipes them. An account that is already stored (same issuer and
// account) keeps its name, so it is reported as existing unless --force. Any other account is
// named after its issuer, or after issuer and account when the issuer repeats in the batch or
// its name is taken, and never replaces a stored account that is not the same one.
func otpImportKeys(ctx context.Context, store secret.OTPStore, keys []secret.OTPKey, what string, o *opts, stdout, stderr io.Writer) int {
	defer func() {
		for _, k := range keys {
			secret.Wipe(k.Secret)
		}
	}()
	type item struct {
		name string
		key  secret.OTPKey
	}
	var items []item
	used := map[string]int{}
	for _, k := range keys {
		if o.issuer != "" {
			if ok, _ := path.Match(strings.ToLower(o.issuer), strings.ToLower(k.Issuer)); !ok {
				continue
			}
		}
		items = append(items, item{key: k})
		used[slug(k.Issuer)]++
	}
	if len(items) == 0 {
		fmt.Fprintln(stdout, "⏩ no matching", what)
		return exitOK
	}
	stored, err := store.List(ctx)
	if err != nil {
		fmt.Fprintln(stderr, "❌", err)
		return otpErrCode(err)
	}
	id := func(issuer, account string) string { return issuer + "\x00" + account }
	taken := map[string]bool{}  // names in the store
	same := map[string]string{} // issuer+account -> the name it is stored under
	for _, m := range stored {
		taken[m.Name] = true
		if m.Issuer != "" || m.Account != "" {
			if _, dup := same[id(m.Issuer, m.Account)]; !dup {
				same[id(m.Issuer, m.Account)] = m.Name
			}
		}
	}
	seen := map[string]bool{}
	for i := range items {
		k := items[i].key
		name, known := same[id(k.Issuer, k.Account)]
		if !known || seen[name] {
			name = slug(k.Issuer)
			if k.Issuer == "" || used[name] > 1 || taken[name] {
				name = slug(k.Issuer + "-" + k.Account)
			}
			for base, n := name, 2; seen[name] || taken[name]; n++ {
				name = fmt.Sprintf("%s-%d", base, n)
			}
		}
		seen[name] = true
		items[i].name = name
	}
	sort.Slice(items, func(i, j int) bool { return items[i].name < items[j].name })
	failed := 0
	for _, it := range items {
		desc := fmt.Sprintf("%s <- %s / %s (%s, %d digits, %ds)", it.name, orDash(it.key.Issuer), orDash(it.key.Account), it.key.Algorithm, it.key.Digits, it.key.Period)
		if o.dryRun {
			fmt.Fprintln(stdout, "📝 would import", desc)
			continue
		}
		if err := store.Add(ctx, it.name, it.key, o.force); err != nil {
			fmt.Fprintf(stdout, "❌ %s: %v\n", desc, err)
			failed++
			continue
		}
		fmt.Fprintln(stdout, "✅ imported", desc)
	}
	if o.dryRun {
		fmt.Fprintln(stdout, "(dry-run: nothing was written)")
	}
	if failed > 0 {
		return exitFailed
	}
	return exitOK
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
