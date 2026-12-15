package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/fqix/autoflow/internal/config"
	"github.com/fqix/autoflow/internal/secret"
	"github.com/fqix/autoflow/internal/term"
)

// masterKeyWait is how long the terminal prompt for a master key waits for input, and how
// long the secret named by otp_key may take to provide the key. Tests shorten it.
var masterKeyWait = time.Minute

// errNoTerminal means there is no terminal to ask on.
var errNoTerminal = errors.New("no terminal")

// askMasterKey asks for a key on the controlling terminal, without echo. It uses /dev/tty
// and not stdin, which may be a pipe carrying a seed (otp add) or the ssh stream (proxy).
// Tests replace it.
var askMasterKey = func(prompt string) ([]byte, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, errNoTerminal
	}
	defer func() { _ = tty.Close() }()
	return term.ReadSecretLineTimeout(tty, tty, prompt, masterKeyWait)
}

// otpConfig loads the config for the otp commands, which only want its otp_key. They have
// to work without a config and with a broken one, so a problem is not an error: it comes
// back as a note, shown only if the key turns out to be needed from the config.
func otpConfig(path string) (*config.Config, string) {
	if _, err := os.Stat(path); err != nil {
		if path != config.DefaultPath() {
			// Asked for with -c: say that it is not there, rather than quietly not using it.
			return nil, fmt.Sprintf("the config cannot be used to find the master key: %v", err)
		}
		return nil, ""
	}
	cfg, err := loadLinted(path)
	if err != nil {
		return nil, fmt.Sprintf("the config cannot be used to find the master key (%s): %v", path, err)
	}
	return cfg, ""
}

// readConfiguredKey returns the key from the secret the config names as otp_key, and what
// to call that source. A config that names none gives nothing. A source that has no key or
// cannot be asked is not fatal either: note says why, and the terminal is next. The source
// may want the user's consent first (a macOS keychain item created with -T "", a password
// manager), so it gets as long as the terminal prompt would wait.
func readConfiguredKey(ctx context.Context, cfg *config.Config, keepass *secret.Keepass) (k *secret.MasterKey, src, note string, err error) {
	if cfg == nil || cfg.OTPKey == "" {
		return nil, "", "", nil
	}
	src = "otp_key (secret " + cfg.OTPKey + ")"
	lctx, cancel := context.WithTimeout(ctx, masterKeyWait)
	defer cancel()
	r := secret.NewResolver(cfg.Secrets)
	r.Keepass = keepass // otp_key may name a keepass source
	text, rerr := r.Resolve(lctx, cfg.OTPKey)
	defer secret.Wipe(text)
	if v := cfg.Secrets[cfg.OTPKey].Env; v != "" {
		// Like AUTOFLOW_OTP_KEY itself, a variable that holds the key must not be inherited
		// by what autoflow starts.
		_ = os.Unsetenv(v)
	}
	switch {
	case lctx.Err() == context.DeadlineExceeded:
		return nil, src, "", fmt.Errorf("%s did not provide the master key within %s", src, masterKeyWait)
	case rerr != nil:
		return nil, src, fmt.Sprintf("%s gave no master key: %v", src, rerr), nil
	}
	if k, err = secret.ParseMasterKey(text); err != nil {
		return nil, src, "", fmt.Errorf("%s: %w", src, err)
	}
	return k, src, "", nil
}

// readTypedKey turns what askMasterKey returned into a key. No terminal gives (nil, nil);
// needMasterKey decides what that means.
func readTypedKey(what string) (*secret.MasterKey, error) {
	text, err := askMasterKey(fmt.Sprintf("%s (hidden; gives up after %s): ", what, masterKeyWait))
	defer secret.Wipe(text)
	switch {
	case errors.Is(err, errNoTerminal):
		return nil, nil
	case errors.Is(err, term.ErrPromptTimeout):
		return nil, fmt.Errorf("no master key was entered within %s: run the command again, or set %s or %s", masterKeyWait, secret.MasterKeyEnv, secret.MasterKeyFileEnv)
	case err != nil:
		return nil, fmt.Errorf("read the master key: %w", err)
	}
	return secret.ParseMasterKey(text)
}

// readNewTypedKey asks twice for a key that is about to become the store's key: nothing
// exists yet to check it against, and a different key than the one that was saved would
// lock every account for good.
func readNewTypedKey(what string) (*secret.MasterKey, error) {
	k, err := readTypedKey(what)
	if err != nil || k == nil {
		return k, err
	}
	again, err := readTypedKey(what + ", once more")
	if err != nil || again == nil || again.ID() != k.ID() {
		k.Wipe()
		again.Wipe()
		if err == nil {
			err = errors.New("the two entries are not the same key; nothing was changed")
		}
		return nil, err
	}
	again.Wipe()
	return k, nil
}

// needMasterKey makes sure the key is at hand before a command that will need it. When it
// did not come from the environment and the accounts in one of the keychains are protected
// (or always is set: the command is about the key itself), it is taken from the secret the
// config names as otp_key, if it names one, else asked for on the terminal, and checked
// against the accounts right away. All of this happens here, before anything runs, so that
// a login never waits on it halfway through. cfg may be nil.
func (o *opts) needMasterKey(ctx context.Context, cfg *config.Config, keychains []string, always bool, stderr io.Writer) error {
	if o.storeFile != "" {
		// The store file stands in for every keychain; say so where the config names one.
		for _, kc := range keychains {
			if kc != "" {
				fmt.Fprintf(stderr, "🟡 the keychain %s named in the config is not used: %s is set\n", kc, secret.StoreFileEnv)
			}
		}
	}
	if o.otpKey != nil {
		return nil
	}
	id := ""
	for _, kc := range keychains {
		// A store that cannot be read is reported by the command itself.
		if v, err := (secret.OTPStore{Run: secret.ExecRunner, Keychain: kc, File: o.storeFile}).KeyID(ctx); err == nil && v != "" {
			id = v
			break
		}
	}
	if id == "" && !always {
		return nil
	}
	if cfg != nil && cfg.OTPKey != "" && cfg.Secrets[cfg.OTPKey].Keepass != nil {
		// The key is kept in KeePass: its passphrase comes first.
		if err := o.needKeepassKey(ctx, cfg, false, stderr); err != nil {
			return err
		}
	}
	k, src, note, err := readConfiguredKey(ctx, cfg, o.keepass)
	if cfg == nil {
		note = o.otpCfgNote
	}
	if err == nil && k == nil {
		if note != "" {
			fmt.Fprintln(stderr, "🟡", note)
		}
		ask, what := readTypedKey, "OTP master key"
		if id == "" {
			ask = readNewTypedKey // it becomes the accounts' key, and nothing can confirm it yet
			if o.storeFile != "" {
				what = "OTP master key for the new store file"
			}
		}
		k, err = ask(what)
		src = "the terminal"
	}
	if err != nil {
		return err
	}
	if k == nil {
		if id != "" {
			// Protected accounts and no way to get the key (no terminal to ask on): stop here.
			// Going on would start a login, answer its password prompt and only then fail at
			// the OTP prompt, which the server counts as a failed attempt.
			return fmt.Errorf("%w, or run the command in a terminal to be asked for it", secret.ErrOTPLocked)
		}
		return nil // nothing is protected yet (otp key migrate): the command reports the missing key
	}
	if id != "" && k.ID() != id {
		k.Wipe()
		return fmt.Errorf("%w: the key from %s is another one", secret.ErrOTPKeyMismatch, src)
	}
	o.otpKey, o.otpKeySrc = k, src
	return nil
}

// otpKeychains returns the keychains of the OTP accounts and password entries behind the
// named secrets: the stores whose master key the secrets need.
func otpKeychains(cfg *config.Config, secrets []string) []string {
	var res []string
	seen := map[string]bool{}
	add := func(kc string) {
		if !seen[kc] {
			seen[kc] = true
			res = append(res, kc)
		}
	}
	for _, n := range secrets {
		s := cfg.Secrets[n]
		if s.OTP != nil {
			add(s.OTP.Keychain)
		}
		if s.Pass != nil {
			add(s.Pass.Keychain)
		}
	}
	return res
}

// loadMasterKeys reads the OTP master key (and, for `otp key rotate`, its replacement) and
// removes the variables that hold a key from this process's environment. Everything
// autoflow starts (steps, command secrets, ssh under proxy) inherits the environment, and
// the key must not travel with it.
func (o *opts) loadMasterKeys() error {
	// Read here as well: it decides which store the key belongs to.
	o.storeFile = os.Getenv(secret.StoreFileEnv)
	var err error
	if o.otpKey, o.otpKeySrc, err = loadMasterKey(secret.MasterKeyEnv, secret.MasterKeyFileEnv); err != nil {
		return err
	}
	o.otpKeyNew, _, err = loadMasterKey(secret.MasterKeyNewEnv, secret.MasterKeyNewFileEnv)
	return err
}

// loadMasterKey returns the key in the variable env, else the one in the file named by
// fileEnv, else nil. The second result is the variable that provided it.
func loadMasterKey(env, fileEnv string) (*secret.MasterKey, string, error) {
	text := os.Getenv(env)
	_ = os.Unsetenv(env)
	source, raw := env, []byte(text)
	if text == "" {
		path := os.Getenv(fileEnv)
		if path == "" {
			return nil, "", nil
		}
		source = fileEnv
		fi, err := os.Stat(path)
		if err != nil {
			return nil, "", fmt.Errorf("%s: %w", fileEnv, err)
		}
		if fi.Mode().Perm()&0o077 != 0 {
			return nil, "", fmt.Errorf("%s: %s can be read by other users (mode %04o); restrict it with chmod 600", fileEnv, path, fi.Mode().Perm())
		}
		if raw, err = os.ReadFile(path); err != nil {
			return nil, "", fmt.Errorf("%s: %w", fileEnv, err)
		}
	}
	defer secret.Wipe(raw)
	k, err := secret.ParseMasterKey(raw)
	if err != nil {
		return nil, "", fmt.Errorf("%s: %w", source, err)
	}
	return k, source, nil
}

func newOTPKeyCmd(a *app) *cobra.Command {
	c := &cobra.Command{
		Use:   "key",
		Short: "master key: new, migrate, rotate, status",
		Long: `The master key encrypts the OTP accounts (AES-256-GCM, one derived key per account) and
every stored password. autoflow never stores it: keep it in a password manager and hand it
over per command, in AUTOFLOW_OTP_KEY or AUTOFLOW_OTP_KEY_FILE. There is no way back to
plain storage and no recovery: without the key, every account has to be enrolled again.`,
		Example: `  autoflow otp key new | pass insert -m autoflow/otp-key
  AUTOFLOW_OTP_KEY=$(pass show autoflow/otp-key) autoflow otp key migrate --dry-run
  AUTOFLOW_OTP_KEY=$(pass show old) AUTOFLOW_OTP_KEY_NEW=$(pass show new) autoflow otp key rotate`,
	}
	group(a, c)
	migrate := &cobra.Command{
		Use:   "migrate",
		Short: "encrypt the stored accounts with the master key",
		Long: `Encrypt the stored accounts with the master key and record the key's id. From then on
every otp and pass command and every flow that uses an account or a stored password needs
the key. It can be repeated: what is encrypted already is only checked.`,
		Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error { return exit(otpKeyMigrate(a)) },
	}
	migrate.Flags().BoolVar(&a.o.dryRun, "dry-run", false, "show which accounts would be encrypted")
	c.AddCommand(
		&cobra.Command{
			Use:   "new",
			Short: "print a new master key (shown once: keep it in a password manager)",
			Args:  cobra.NoArgs,
			RunE:  func(*cobra.Command, []string) error { return exit(otpKeyNew(a.stdout, a.stderr)) },
		},
		migrate,
		&cobra.Command{
			Use:   "rotate",
			Short: "re-encrypt with a new key, given in AUTOFLOW_OTP_KEY_NEW or AUTOFLOW_OTP_KEY_NEW_FILE",
			Args:  cobra.NoArgs,
			RunE:  func(*cobra.Command, []string) error { return exit(otpKeyRotate(a)) },
		},
		&cobra.Command{
			Use:   "status",
			Short: "whether the accounts are protected and the key at hand is the right one",
			Args:  cobra.NoArgs,
			RunE: func(*cobra.Command, []string) error {
				ctx := context.Background()
				store, err := a.otpStore(ctx, keyAsIs)
				if err != nil {
					return err
				}
				return exit(otpKeyStatus(ctx, store, a.o, a.stdout, a.stderr))
			},
		},
	)
	return c
}

func otpKeyNew(stdout, stderr io.Writer) int {
	k, err := secret.NewMasterKey()
	if err != nil {
		fmt.Fprintln(stderr, "❌", err)
		return exitFailed
	}
	text := k.Text()
	k.Wipe()
	// The key alone on stdout, so it can be piped straight into a password manager.
	_, err = fmt.Fprintf(stdout, "%s\n", text)
	secret.Wipe(text)
	if err != nil {
		return exitFailed
	}
	fmt.Fprintln(stderr, "📝 this is the only time the key is shown: keep it in a password manager. Without it, the accounts it protects cannot be read.")
	fmt.Fprintf(stderr, "👉 then encrypt the stored accounts with it: %s=<key> autoflow otp key migrate\n", secret.MasterKeyEnv)
	return exitOK
}

func otpKeyMigrate(a *app) int {
	ctx, o, stdout, stderr := context.Background(), a.o, a.stdout, a.stderr
	store, err := a.otpStore(ctx, keyAlways)
	if err != nil {
		return exitUsage
	}
	changes, err := store.Migrate(ctx, o.dryRun)
	if err != nil {
		fmt.Fprintln(stderr, "❌", err)
		return otpErrCode(err)
	}
	if printOTPChanges(changes, stdout) > 0 {
		fmt.Fprintln(stderr, "❌ some accounts are not encrypted; fix them and run `autoflow otp key migrate` again")
		return exitFailed
	}
	if o.dryRun {
		fmt.Fprintln(stdout, "(dry-run: nothing was written)")
		return exitOK
	}
	fmt.Fprintf(stdout, "✅ the OTP accounts are protected by master key %s: every otp and pass command and every flow that uses an account or a stored password now needs it\n", store.Key.ID())
	return exitOK
}

func otpKeyRotate(a *app) int {
	ctx, o, stdout, stderr := context.Background(), a.o, a.stdout, a.stderr
	store, err := a.otpStore(ctx, keyAlways)
	if err != nil {
		return exitUsage
	}
	if o.otpKey != nil && o.otpKeyNew == nil {
		var err error
		if o.otpKeyNew, err = readNewTypedKey("New OTP master key"); err != nil {
			fmt.Fprintln(stderr, "❌", err)
			return exitUsage
		}
	}
	changes, err := store.Rotate(ctx, o.otpKeyNew)
	failed := printOTPChanges(changes, stdout)
	if err != nil {
		fmt.Fprintln(stderr, "❌", err)
		return otpErrCode(err)
	}
	if failed > 0 {
		fmt.Fprintln(stderr, "❌ some entries were not re-encrypted, so the current key stays in use; fix them and run `autoflow otp key rotate` again")
		return exitFailed
	}
	fmt.Fprintf(stdout, "✅ the OTP accounts and passwords now use master key %s: set it as %s from now on\n", o.otpKeyNew.ID(), secret.MasterKeyEnv)
	return exitOK
}

// printOTPChanges prints one line per account and password entry and returns how many failed.
func printOTPChanges(changes []secret.OTPChange, stdout io.Writer) int {
	failed := 0
	for _, c := range changes {
		name := c.Name
		if c.Kind == secret.KindPassword {
			name = "password " + c.Name
		}
		switch c.Action {
		case secret.OTPEncrypted:
			fmt.Fprintln(stdout, "✅ encrypted", name)
		case secret.OTPRotated:
			fmt.Fprintln(stdout, "✅ re-encrypted", name)
		case secret.OTPUnchanged:
			fmt.Fprintf(stdout, "⏩ %s is already encrypted with this key\n", name)
		case secret.OTPPlanned:
			fmt.Fprintln(stdout, "📝 would encrypt", name)
		default:
			fmt.Fprintf(stdout, "❌ %s: %v\n", name, c.Err)
			failed++
		}
	}
	return failed
}

// otpKeyStatus is `otp key status`. It reads no secret and needs no key: it says whether the
// accounts are protected, whether the key at hand is the right one, and what is left to do.
// Exit code 1 means something needs attention.
func otpKeyStatus(ctx context.Context, store secret.OTPStore, o *opts, stdout, stderr io.Writer) int {
	st, err := store.KeyStatus(ctx)
	if err != nil {
		fmt.Fprintln(stderr, "❌", err)
		return exitFailed
	}
	if store.Key == nil && st.StoreKeyID != "" {
		// No prompt here, but a key the config knows where to get counts as being at hand.
		if o.otpCfg != nil && o.otpCfg.OTPKey != "" && o.otpCfg.Secrets[o.otpCfg.OTPKey].Keepass != nil {
			// The status is shown either way; reading the key from KeePass then fails with its reason.
			if err := o.needKeepassKey(ctx, o.otpCfg, false, stderr); err != nil {
				fmt.Fprintln(stderr, "🟡", err)
			}
		}
		k, src, note, err := readConfiguredKey(ctx, o.otpCfg, o.keepass)
		switch {
		case err != nil:
			fmt.Fprintln(stderr, "❌", err)
			return exitUsage
		case k != nil:
			store.Key, o.otpKeySrc = k, src
		case note != "" || o.otpCfgNote != "":
			fmt.Fprintln(stderr, "🟡", note+o.otpCfgNote)
		}
	}
	ok := true
	if store.File != "" {
		fmt.Fprintf(stdout, "📄 store file %s (%s)\n", store.File, secret.StoreFileEnv)
	}
	if st.StoreKeyID == "" {
		fmt.Fprintln(stdout, "⏩ the OTP accounts are not protected by a master key")
	} else {
		fmt.Fprintf(stdout, "✅ the OTP accounts are protected by master key %s\n", st.StoreKeyID)
	}
	switch {
	case store.Key == nil && st.StoreKeyID == "":
	case store.Key == nil:
		fmt.Fprintf(stdout, "❌ no master key at hand: set %s or %s, or name the secret that holds it with otp_key in the config\n", secret.MasterKeyEnv, secret.MasterKeyFileEnv)
		ok = false
	case st.StoreKeyID == "":
		fmt.Fprintf(stdout, "🟡 %s provides key %s, but the accounts are not encrypted yet: run `autoflow otp key migrate`\n", o.otpKeySrc, store.Key.ID())
		ok = false
	case store.Key.ID() != st.StoreKeyID:
		fmt.Fprintf(stdout, "❌ %s provides key %s, which is not the key of the stored accounts\n", o.otpKeySrc, store.Key.ID())
		ok = false
	default:
		fmt.Fprintf(stdout, "✅ %s provides that key\n", o.otpKeySrc)
	}
	fmt.Fprintf(stdout, "📊 %d account(s) encrypted, %d not encrypted\n", len(st.Sealed), len(st.Plain))
	if len(st.Passwords) > 0 {
		fmt.Fprintf(stdout, "📊 %d password(s), always encrypted\n", len(st.Passwords))
	}
	if st.StoreKeyID != "" && len(st.Plain) > 0 {
		fmt.Fprintf(stdout, "🟡 not encrypted: %s (run `autoflow otp key migrate`)\n", strings.Join(st.Plain, ", "))
		ok = false
	}
	if !ok {
		return exitFailed
	}
	return exitOK
}

// otpKeyErr reports whether err is about the master key rather than about one account.
func otpKeyErr(err error) bool {
	return errors.Is(err, secret.ErrOTPLocked) || errors.Is(err, secret.ErrOTPKeyMismatch) || errors.Is(err, secret.ErrOTPUnprotected) ||
		errors.Is(err, secret.ErrFileNeedsKey)
}
