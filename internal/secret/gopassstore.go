package secret

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"filippo.io/age"
	"github.com/gopasspw/gopass/pkg/appdir"
	"github.com/gopasspw/gopass/pkg/ctxutil"
	"github.com/gopasspw/gopass/pkg/gopass"
	"github.com/gopasspw/gopass/pkg/gopass/api"
	"github.com/gopasspw/gopass/pkg/gopass/secrets"
)

// GopassStore writes to the user's gopass password store, through the same Go API that the
// gopass source reads with, and sets up a new age store without the gopass command. It uses
// gopass's own configuration and directories, so the gopass command, if there is one, sees
// the same store.
type GopassStore struct {
	// Passphrase unlocks the age identities (gopass decrypts them to write as well as to
	// read). Without it unlocking is left to gopass: its age agent, gpg-agent or pinentry.
	Passphrase []byte
}

// GopassAgeRecipientsFile marks an age store; it lists the public keys entries are
// encrypted to (gopass's age.IDFile).
const GopassAgeRecipientsFile = ".age-recipients"

// GopassScryptWorkFactor is the scrypt work factor (log2 N) of a new identities file; 0
// keeps age's default. Tests lower it.
var GopassScryptWorkFactor = 0

// GopassIdentitiesFile is where gopass keeps its age identities, encrypted with the
// passphrase.
func GopassIdentitiesFile() string {
	return filepath.Join(appdir.UserConfig(), "age", "identities")
}

func (s GopassStore) ctx(ctx context.Context) context.Context {
	ctx = quiet(ctx)
	if len(s.Passphrase) > 0 {
		// gopass takes it as a string, which cannot be wiped.
		ctx = ctxutil.WithAgePassphrase(ctx, string(s.Passphrase))
	}
	return ctx
}

func (s GopassStore) open(ctx context.Context) (*api.Gopass, error) {
	g, err := api.New(ctx)
	if errors.Is(err, api.ErrNotInitialized) {
		return nil, errors.New("there is no gopass password store yet: set one up with `autoflow gopass init`")
	}
	if err != nil {
		return nil, fmt.Errorf("open the gopass store: %w", err)
	}
	return g, nil
}

// GopassSetup tells what Init did.
type GopassSetup struct {
	Store       string // the root store's directory
	Identities  string // the age identities file
	Recipient   string // the public key entries are encrypted to
	NewIdentity bool   // false: an existing identities file was reused
}

// Init sets up an age store as gopass's root store, where gopass's configuration says it is
// (by default ~/.local/share/gopass/stores/root): a new X25519 identity in the identities
// file, encrypted with the passphrase, and the store's recipients file. An identities file
// that already exists is reused when the passphrase opens it. A store that is already set
// up is left alone. The store keeps its files in a plain directory, without git.
func (s GopassStore) Init(ctx context.Context) (GopassSetup, error) {
	var res GopassSetup
	if len(s.Passphrase) == 0 {
		return res, errors.New("a new gopass store needs a passphrase")
	}
	ctx = s.ctx(ctx)
	// api.New also writes gopass's default configuration, which names the root store's
	// directory, when there is none yet.
	if _, err := api.New(ctx); err == nil {
		return res, errors.New("there already is a gopass store; nothing was changed")
	} else if !errors.Is(err, api.ErrNotInitialized) {
		return res, fmt.Errorf("look for a gopass store: %w", err)
	}
	dir, err := gopassRootStore()
	if err != nil {
		return res, err
	}
	res.Store, res.Identities = dir, GopassIdentitiesFile()

	var id *age.X25519Identity
	switch buf, err := os.ReadFile(res.Identities); {
	case err == nil && !bytes.Contains(buf, []byte("\n-> scrypt ")):
		return res, fmt.Errorf("the age identities in %s are not protected by a passphrase (a hardware key?): set the store up with the gopass command", res.Identities)
	case err == nil:
		if id, err = s.existingIdentity(buf); err != nil {
			return res, err
		}
	case errors.Is(err, os.ErrNotExist):
		// The kind of identity gopass's own setup generates (gopass v1.17.8), not age's
		// post-quantum hybrid one, which gopass does not create yet.
		if id, err = age.GenerateX25519Identity(); err != nil { //nolint:staticcheck // see above
			return res, err
		}
		if err := s.writeIdentities(res.Identities, id); err != nil {
			return res, err
		}
		res.NewIdentity = true
	default:
		return res, err
	}
	res.Recipient = id.Recipient().String()

	if err := os.MkdirAll(dir, 0o700); err != nil {
		return res, err
	}
	recp := filepath.Join(dir, GopassAgeRecipientsFile)
	if err := os.WriteFile(recp, []byte(res.Recipient+"\n"), 0o600); err != nil {
		return res, err
	}
	// The store must open, and the identity must be able to read what is written to it.
	if _, err := s.open(ctx); err != nil {
		return res, err
	}
	return res, nil
}

// openIdentities decrypts an identities file with the passphrase.
func (s GopassStore) openIdentities(buf []byte) ([]age.Identity, error) {
	sid, err := age.NewScryptIdentity(string(s.Passphrase))
	if err != nil {
		return nil, err
	}
	r, err := age.Decrypt(bytes.NewReader(buf), sid)
	if err != nil {
		return nil, fmt.Errorf("the passphrase does not open the age identities in %s: %w", GopassIdentitiesFile(), err)
	}
	plain, err := io.ReadAll(r)
	defer Wipe(plain)
	if err != nil {
		return nil, err
	}
	ids, err := age.ParseIdentities(bytes.NewReader(plain))
	if err != nil {
		return nil, fmt.Errorf("the age identities in %s: %w", GopassIdentitiesFile(), err)
	}
	return ids, nil
}

// existingIdentity returns the first X25519 identity of an identities file that is already
// there.
func (s GopassStore) existingIdentity(buf []byte) (*age.X25519Identity, error) {
	ids, err := s.openIdentities(buf)
	if err != nil {
		return nil, err
	}
	for _, id := range ids {
		if x, ok := id.(*age.X25519Identity); ok {
			return x, nil
		}
	}
	return nil, fmt.Errorf("%s holds no X25519 age identity to encrypt the store to", GopassIdentitiesFile())
}

// CheckPassphrase tells whether the passphrase opens the age identities, without going
// through gopass, so that a wrong one stops a command before a flow starts rather than
// halfway through a login. A missing identities file, or one that a passphrase does not
// protect (a hardware key), gives nil: gopass decides then.
func (s GopassStore) CheckPassphrase() error {
	buf, err := os.ReadFile(GopassIdentitiesFile())
	if err != nil || !bytes.Contains(buf, []byte("\n-> scrypt ")) {
		return nil
	}
	_, err = s.openIdentities(buf)
	return err
}

// writeIdentities writes the identities file the way gopass does: the identities, one per
// line, age-encrypted with the passphrase.
func (s GopassStore) writeIdentities(path string, id *age.X25519Identity) error {
	rcp, err := age.NewScryptRecipient(string(s.Passphrase))
	if err != nil {
		return err
	}
	if GopassScryptWorkFactor > 0 {
		rcp.SetWorkFactor(GopassScryptWorkFactor)
	}
	var out bytes.Buffer
	w, err := age.Encrypt(&out, rcp)
	if err != nil {
		return err
	}
	if _, err := io.WriteString(w, id.String()); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(out.Bytes()); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// gopassConfig reads a value from gopass's configuration, which is in git-config format
// ([section] then key = value lines).
func gopassConfig(section, key string) (string, bool, error) {
	buf, err := os.ReadFile(filepath.Join(api.ConfigDir(), "config"))
	if err != nil {
		return "", false, err
	}
	cur := ""
	sc := bufio.NewScanner(bytes.NewReader(buf))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "[") {
			cur = strings.ToLower(strings.Trim(line, "[] \t"))
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok && cur == section && strings.TrimSpace(k) == key {
			return strings.Trim(strings.TrimSpace(v), `"`), true, nil
		}
	}
	return "", false, sc.Err()
}

// gopassRootStore returns the root store's directory, from gopass's configuration.
func gopassRootStore() (string, error) {
	v, ok, err := gopassConfig("mounts", "path")
	if err != nil {
		return "", fmt.Errorf("read gopass's configuration: %w", err)
	}
	if !ok || v == "" {
		return "", errors.New("gopass's configuration names no root store ([mounts] path)")
	}
	if rest, ok := strings.CutPrefix(v, "~"); ok {
		v = filepath.Join(appdir.UserHome(), rest)
	}
	return filepath.Clean(v), nil
}

// GopassUsesAge reports whether the root store is an age store whose identities gopass
// would have to unlock itself, because no age agent is turned on in its configuration. A
// store that is not set up, a gpg store or one with the agent on gives false.
func GopassUsesAge() bool {
	dir, err := gopassRootStore()
	if err != nil {
		return false
	}
	if _, err := os.Stat(filepath.Join(dir, GopassAgeRecipientsFile)); err != nil {
		return false
	}
	v, _, _ := gopassConfig("age", "agent-enabled")
	return !strings.EqualFold(v, "true")
}

// List returns the names of the store's entries, sorted.
func (s GopassStore) List(ctx context.Context) ([]string, error) {
	ctx = s.ctx(ctx)
	g, err := s.open(ctx)
	if err != nil {
		return nil, err
	}
	names, err := g.List(ctx)
	if err != nil {
		return nil, fmt.Errorf("list the gopass store: %w", err)
	}
	sort.Strings(names)
	return names, nil
}

// Exists reports whether the store has an entry called name; it decrypts nothing.
func (s GopassStore) Exists(ctx context.Context, name string) (bool, error) {
	ctx = s.ctx(ctx)
	g, err := s.open(ctx)
	if err != nil {
		return false, err
	}
	return g.Exists(ctx, name), nil
}

// GopassChange is what to write into an entry: a new password (its first line) and fields
// ("key: value" lines, such as user, url or otpauth). Fields of an existing entry that are
// not named keep their value.
type GopassChange struct {
	Password *string
	Fields   map[string]string
}

// Set writes an entry: a new one, or with replace the change applied to the existing one.
// Without replace an existing entry is an error. It returns whether the entry is new.
func (s GopassStore) Set(ctx context.Context, name string, c GopassChange, replace bool) (bool, error) {
	ctx = s.ctx(ctx)
	g, err := s.open(ctx)
	if err != nil {
		return false, err
	}
	var sec gopass.Secret = secrets.NewAKV()
	created := !g.Exists(ctx, name)
	if !created {
		if !replace {
			return false, fmt.Errorf("gopass already has an entry %q", name)
		}
		if sec, err = g.Get(ctx, name, "latest"); err != nil {
			return false, fmt.Errorf("decrypt gopass entry %q: %w", name, err)
		}
	}
	if c.Password != nil {
		sec.SetPassword(*c.Password)
	}
	keys := make([]string, 0, len(c.Fields))
	for k := range c.Fields {
		keys = append(keys, k)
	}
	sort.Strings(keys) // fields of a new entry in a fixed order
	for _, k := range keys {
		if err := sec.Set(k, c.Fields[k]); err != nil {
			return false, fmt.Errorf("gopass entry %q: field %s: %w", name, k, err)
		}
	}
	if err := g.Set(ctx, name, sec); err != nil {
		return false, fmt.Errorf("write gopass entry %q: %w", name, err)
	}
	return created, nil
}

// Get decrypts an entry.
func (s GopassStore) Get(ctx context.Context, name string) (GopassEntry, error) {
	ctx = s.ctx(ctx)
	g, err := s.open(ctx)
	if err != nil {
		return nil, err
	}
	if !g.Exists(ctx, name) {
		return nil, fmt.Errorf("gopass has no entry %q", name)
	}
	sec, err := g.Get(ctx, name, "latest")
	if err != nil {
		return nil, fmt.Errorf("decrypt gopass entry %q: %w", name, err)
	}
	return gopassSecret{sec}, nil
}
