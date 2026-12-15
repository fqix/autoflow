package secret

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/tobischo/argon2"
	kp "github.com/tobischo/gokeepasslib/v3"
	w "github.com/tobischo/gokeepasslib/v3/wrappers"

	"github.com/fqix/autoflow/internal/config"
	"github.com/fqix/autoflow/internal/lockfile"
)

// Keepass is a KeePass database file (KDBX), read and written in-process through
// gokeepasslib. It is opened with a passphrase and, optionally, a key file; it is decrypted
// once (the key derivation is the slow part) and its entries are kept as field maps.
// gokeepasslib keeps values as strings, which cannot be wiped. Safe for concurrent use.
//
// An entry is named by its path below the root group: groups and title separated by /, such
// as work/vpn. Fields are KeePass's (Title, UserName, Password, URL, Notes) and custom ones.
type Keepass struct {
	File       string
	KeyFile    string
	Passphrase []byte
	// Only, when not nil, limits the entries kept after Open to these paths, so that a flow
	// holds no more of the database than its secrets name.
	Only map[string]bool

	mu      sync.Mutex
	entries map[string]map[string]string // nil until Open; path -> field -> value
	dup     map[string]bool              // paths that name more than one entry
}

// The KDF parameters of a new database: Argon2d (gokeepasslib cannot open Argon2id) with
// KeepassArgon2Memory bytes and as many iterations as take about KeepassUnlockTime here, at
// least 2. Tests lower both.
var (
	KeepassArgon2Memory uint64 = 64 << 20
	KeepassUnlockTime          = 500 * time.Millisecond
)

// kdfArgon2id is KeePass's id of the Argon2id key derivation, which gokeepasslib does not
// implement: it would read such a file as an AES-KDF one and fail as if the passphrase were wrong.
var kdfArgon2id = []byte{0x9E, 0x29, 0x8B, 0x19, 0x56, 0xDB, 0x47, 0x73, 0xB2, 0x3D, 0xFC, 0x3E, 0xC6, 0xF0, 0xA1, 0xE6}

// keepassBeforeRename runs between encoding a changed database and replacing the file; tests
// use it to change the file behind Update's back.
var keepassBeforeRename = func() {}

// standardFields are KeePass's own fields. Any other field autoflow writes is protected
// (kept encrypted in memory by KeePass and shown hidden by KeePassXC), like the Password.
var standardFields = map[string]bool{"Title": true, "UserName": true, "URL": true, "Notes": true}

func (k *Keepass) credentials() (*kp.DBCredentials, error) {
	if k.KeyFile == "" {
		return kp.NewPasswordCredentials(string(k.Passphrase)), nil
	}
	c, err := kp.NewPasswordAndKeyCredentials(string(k.Passphrase), k.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("read the key file %s: %w", k.KeyFile, err)
	}
	return c, nil
}

// decode decrypts the database in raw and unlocks its protected values.
func (k *Keepass) decode(raw []byte) (*kp.Database, error) {
	creds, err := k.credentials()
	if err != nil {
		return nil, err
	}
	db := kp.NewDatabase()
	db.Credentials = creds
	err = kp.NewDecoder(bytes.NewReader(raw)).Decode(db)
	// Checked whether or not decoding failed: gokeepasslib takes the id for AES-KDF.
	if h := db.Header; h != nil && h.FileHeaders != nil && h.FileHeaders.KdfParameters != nil &&
		bytes.Equal(h.FileHeaders.KdfParameters.UUID, kdfArgon2id) {
		return nil, fmt.Errorf("the KeePass database %s uses the Argon2id key derivation, which autoflow cannot open: switch it to Argon2d in KeePassXC's database security settings", k.File)
	}
	if err != nil {
		if strings.HasPrefix(err.Error(), "Wrong password?") {
			return nil, fmt.Errorf("open the KeePass database %s: wrong passphrase or key file", k.File)
		}
		return nil, fmt.Errorf("open the KeePass database %s: %w", k.File, err)
	}
	if err := db.UnlockProtectedEntries(); err != nil {
		return nil, fmt.Errorf("open the KeePass database %s: %w", k.File, err)
	}
	return db, nil
}

// read returns the file and its state, taken before reading, so that a change made while it is
// read shows up as one when Update compares the state again.
func (k *Keepass) read() ([]byte, fs.FileInfo, error) {
	st, err := os.Stat(k.File)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, fmt.Errorf("there is no KeePass database %s yet: create one with `autoflow keepass init`", k.File)
	}
	if err != nil {
		return nil, nil, err
	}
	raw, err := os.ReadFile(k.File)
	return raw, st, err
}

// Open decrypts the database, which checks the passphrase and key file, and keeps its
// entries (those in Only, when it is set). It does nothing once it succeeded.
func (k *Keepass) Open() error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.entries != nil {
		return nil
	}
	raw, _, err := k.read()
	if err != nil {
		return err
	}
	db, err := k.decode(raw)
	if err != nil {
		return err
	}
	k.entries, k.dup = map[string]map[string]string{}, map[string]bool{}
	walkKeepass(db, func(path string, e *kp.Entry) {
		if k.Only != nil && !k.Only[path] {
			return
		}
		if _, seen := k.entries[path]; seen {
			k.dup[path] = true
		}
		f := make(map[string]string, len(e.Values))
		for _, v := range e.Values {
			f[v.Key] = v.Value.Content
		}
		k.entries[path] = f
	})
	return nil
}

// Entry returns the fields of the entry at path (a copy), opening the database first.
func (k *Keepass) Entry(path string) (map[string]string, error) {
	if err := k.Open(); err != nil {
		return nil, err
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	f, ok := k.entries[path]
	switch {
	case !ok:
		return nil, fmt.Errorf("the KeePass database has no entry %q (see autoflow keepass ls)", path)
	case k.dup[path]:
		return nil, fmt.Errorf("the KeePass database has more than one entry %q; rename one so that its path is unique", path)
	}
	out := make(map[string]string, len(f))
	for n, v := range f {
		out[n] = v
	}
	return out, nil
}

// Names returns the paths of the entries, sorted.
func (k *Keepass) Names() ([]string, error) {
	if err := k.Open(); err != nil {
		return nil, err
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	names := make([]string, 0, len(k.entries))
	for n := range k.entries {
		names = append(names, n)
	}
	sort.Strings(names)
	return names, nil
}

// walkKeepass calls fn for every entry with its path below the root group. History entries
// are not entries of their own.
func walkKeepass(db *kp.Database, fn func(path string, e *kp.Entry)) {
	var walk func(g *kp.Group, prefix string)
	walk = func(g *kp.Group, prefix string) {
		for i := range g.Entries {
			fn(prefix+g.Entries[i].GetTitle(), &g.Entries[i])
		}
		for i := range g.Groups {
			walk(&g.Groups[i], prefix+g.Groups[i].Name+"/")
		}
	}
	for i := range db.Content.Root.Groups {
		walk(&db.Content.Root.Groups[i], "")
	}
}

// KeepassSeed returns the OTP seed in an entry's fields: the field named field if one is
// given, else the otp field, where KeePassXC keeps it (an otpauth:// link or a bare base32
// seed). Callers must Wipe the result.
func KeepassSeed(fields map[string]string, field string) ([]byte, error) {
	if field == "" {
		field = "otp"
	}
	v, ok := fields[field]
	if !ok || v == "" {
		return nil, fmt.Errorf("the KeePass entry has no %s field with an OTP seed", field)
	}
	return []byte(v), nil
}

// fetchKeepass reads the value of a keepass source, or with otp the current code.
func (r *Resolver) fetchKeepass(_ context.Context, ref *config.KeepassRef) ([]byte, error) {
	if r.Keepass == nil {
		return nil, errors.New("the KeePass database is locked: its passphrase was not given (name the secret that holds it as keepass.key, or run in a terminal to be asked for it)")
	}
	f, err := r.Keepass.Entry(ref.Entry)
	if err != nil {
		return nil, err
	}
	if ref.OTP {
		seed, err := KeepassSeed(f, ref.Field)
		if err != nil {
			return nil, fmt.Errorf("KeePass entry %q: %w", ref.Entry, err)
		}
		k, err := ParseOTPInput(seed, OTPKey{})
		Wipe(seed)
		if err != nil {
			return nil, fmt.Errorf("the OTP seed in KeePass entry %q: %w", ref.Entry, err)
		}
		defer Wipe(k.Secret)
		return TOTP(k.Secret, r.Now(), k.Period, k.Digits, k.Algorithm)
	}
	field := ref.Field
	if field == "" {
		field = "Password"
	}
	v, ok := f[field]
	if !ok {
		return nil, fmt.Errorf("KeePass entry %q has no field %q", ref.Entry, field)
	}
	return []byte(v), nil
}

// KeepassChange is what to write into an entry: a new password and other fields (KeePass's
// names: UserName, URL, Notes, otp or custom ones). Fields of an existing entry that are not
// named keep their value.
type KeepassChange struct {
	Password *string
	Fields   map[string]string
}

// KeepassEditor changes a decrypted database inside Update.
type KeepassEditor struct {
	db  *kp.Database
	now w.TimeWrapper
}

// Exists reports whether there is an entry at path.
func (ed *KeepassEditor) Exists(path string) bool {
	found := false
	walkKeepass(ed.db, func(p string, _ *kp.Entry) { found = found || p == path })
	return found
}

// Set writes an entry: a new one (with the groups on its path), or with replace the change
// applied to the existing one, whose previous state goes into its history. Without replace an
// existing entry is an error. It returns whether the entry is new.
func (ed *KeepassEditor) Set(path string, c KeepassChange, replace bool) (bool, error) {
	parts := strings.Split(path, "/")
	if strings.TrimSpace(path) != path || slices.Contains(parts, "") {
		return false, fmt.Errorf("invalid KeePass entry %q: groups and title separated by /", path)
	}
	// Looked up the way reads find it, in every top-level group.
	var found []*kp.Entry
	walkKeepass(ed.db, func(p string, e *kp.Entry) {
		if p == path {
			found = append(found, e)
		}
	})
	if len(found) > 1 {
		return false, fmt.Errorf("the KeePass database has more than one entry %q; nothing was written", path)
	}
	var e *kp.Entry
	if len(found) == 1 {
		e = found[0]
	}
	created := e == nil
	switch {
	case created:
		g := &ed.db.Content.Root.Groups[0]
		for _, name := range parts[:len(parts)-1] {
			g = childGroup(g, name)
		}
		title := parts[len(parts)-1]
		n := kp.NewEntry()
		for _, f := range []string{"Title", "UserName", "Password", "URL", "Notes"} {
			setValue(&n, f, "")
		}
		setValue(&n, "Title", title)
		g.Entries = append(g.Entries, n)
		e = &g.Entries[len(g.Entries)-1]
	case !replace:
		return false, fmt.Errorf("the KeePass database already has an entry %q", path)
	default:
		ed.saveHistory(e)
	}
	if c.Password != nil {
		setValue(e, "Password", *c.Password)
	}
	for f, v := range c.Fields {
		setValue(e, f, v)
	}
	e.Times.LastModificationTime = &ed.now
	return created, nil
}

// childGroup returns g's subgroup called name, adding it when there is none.
func childGroup(g *kp.Group, name string) *kp.Group {
	for i := range g.Groups {
		if g.Groups[i].Name == name {
			return &g.Groups[i]
		}
	}
	n := kp.NewGroup()
	n.Name = name
	g.Groups = append(g.Groups, n)
	return &g.Groups[len(g.Groups)-1]
}

func setValue(e *kp.Entry, key, v string) {
	val := kp.V{Content: v}
	if !standardFields[key] {
		val.Protected = w.NewBoolWrapper(true)
	}
	if i := e.GetIndex(key); i >= 0 {
		val.Protected = w.NewBoolWrapper(e.Values[i].Value.Protected.Bool || val.Protected.Bool)
		e.Values[i].Value = val
		return
	}
	e.Values = append(e.Values, kp.ValueData{Key: key, Value: val})
}

// saveHistory puts a copy of e into its history, the way KeePass does: one History element
// holds the earlier states, which have no history of their own, oldest first, at most
// HistoryMaxItems of them (when that is positive).
func (ed *KeepassEditor) saveHistory(e *kp.Entry) {
	old := e.Clone()
	old.Histories = nil
	if len(e.Histories) == 0 {
		e.Histories = []kp.History{{}}
	}
	h := &e.Histories[0]
	h.Entries = append(h.Entries, old)
	if m := ed.db.Content.Meta; m != nil && m.HistoryMaxItems > 0 && int64(len(h.Entries)) > m.HistoryMaxItems {
		h.Entries = h.Entries[int64(len(h.Entries))-m.HistoryMaxItems:]
	}
}

// Update decrypts the database, lets fn change it and writes it back, all under a lock file
// next to it. Only KDBX 4 databases are written (gokeepasslib writes attachments of KDBX 3
// ones that KeePassXC cannot read). The file is replaced atomically; when another program
// (KeePassXC) changed it in the meantime nothing is written. Nothing is written either when
// fn fails.
func (k *Keepass) Update(ctx context.Context, fn func(*KeepassEditor) error) error {
	release, err := lockfile.Acquire(ctx, k.File+".lock", 100*time.Millisecond, nil)
	if err != nil {
		return fmt.Errorf("lock the KeePass database: %w", err)
	}
	defer release()
	raw, st, err := k.read()
	if err != nil {
		return err
	}
	db, err := k.decode(raw)
	if err != nil {
		return err
	}
	if !db.Header.IsKdbx4() {
		return fmt.Errorf("%s is a KDBX 3 database, which autoflow only reads: save it as KDBX 4 in KeePassXC (an Argon2d key derivation does that) to write to it", k.File)
	}
	if len(db.Content.Root.Groups) == 0 {
		return fmt.Errorf("the KeePass database %s has no root group", k.File)
	}
	if err := fn(&KeepassEditor{db: db, now: w.Now(w.WithKDBX4Formatting)}); err != nil {
		return err
	}
	if err := k.write(db, st, raw); err != nil {
		return err
	}
	k.mu.Lock()
	k.entries, k.dup = nil, nil // the next read sees the change
	k.mu.Unlock()
	return nil
}

// write encodes db and replaces the file with it. st and raw are the file as it was read (nil
// for a new one, which must not exist).
func (k *Keepass) write(db *kp.Database, st fs.FileInfo, raw []byte) error {
	if err := db.LockProtectedEntries(); err != nil {
		return err
	}
	var buf bytes.Buffer
	if err := kp.NewEncoder(&buf).Encode(db); err != nil {
		return fmt.Errorf("encode the KeePass database: %w", err)
	}
	dir := filepath.Dir(k.File)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(k.File)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) //nolint:errcheck // gone after the rename
	mode := fs.FileMode(0o600)
	if st != nil {
		mode = st.Mode().Perm()
	}
	_, err = tmp.Write(buf.Bytes())
	if err == nil {
		err = tmp.Chmod(mode)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("write the KeePass database: %w", err)
	}
	keepassBeforeRename()
	now, err := os.Stat(k.File)
	switch {
	case st == nil && err == nil:
		return fmt.Errorf("there already is a file %s; nothing was written", k.File)
	case st == nil && !errors.Is(err, fs.ErrNotExist):
		return err
	case st != nil && err != nil:
		return err
	case st != nil:
		// The content too: a coarse mtime can hide a save of the same size.
		cur, err := os.ReadFile(k.File)
		if err != nil {
			return err
		}
		if now.Size() != st.Size() || !now.ModTime().Equal(st.ModTime()) || !bytes.Equal(cur, raw) {
			return fmt.Errorf("%s was changed by another program (KeePassXC?) while autoflow was writing; nothing was written: close it there and try again", k.File)
		}
	}
	if err := os.Rename(tmp.Name(), k.File); err != nil {
		return fmt.Errorf("write the KeePass database: %w", err)
	}
	return nil
}

// Create writes a new, empty KDBX 4 database (Argon2d, ChaCha20) at File, locked with the
// passphrase and the key file, if any. An existing file is an error.
func (k *Keepass) Create(ctx context.Context) error {
	if len(k.Passphrase) == 0 {
		return errors.New("a new KeePass database needs a passphrase")
	}
	release, err := lockfile.Acquire(ctx, k.File+".lock", 100*time.Millisecond, nil)
	if err != nil {
		return fmt.Errorf("lock the KeePass database: %w", err)
	}
	defer release()
	if _, err := os.Stat(k.File); err == nil {
		return fmt.Errorf("there already is a file %s; nothing was changed", k.File)
	}
	creds, err := k.credentials()
	if err != nil {
		return err
	}
	db := kp.NewDatabase(kp.WithDatabaseKDBXVersion40())
	db.Credentials = creds
	p := db.Header.FileHeaders.KdfParameters // Argon2d, as gokeepasslib sets it up
	p.Memory = KeepassArgon2Memory
	p.Iterations = argon2Iterations(KeepassArgon2Memory, p.Parallelism, KeepassUnlockTime)
	m := db.Content.Meta
	m.Generator, m.DatabaseName = "autoflow", "autoflow"
	m.MemoryProtection.ProtectPassword = w.NewBoolWrapper(true)
	m.RecycleBinEnabled = w.NewBoolWrapper(true)
	root := kp.NewGroup()
	root.Name = "Root"
	db.Content.Root.Groups = []kp.Group{root}
	return k.write(db, nil, nil)
}

// argon2Iterations returns how many Argon2d iterations over mem bytes take about target
// here, at least 2.
func argon2Iterations(mem uint64, par uint32, target time.Duration) uint64 {
	if target <= 0 {
		return 2
	}
	salt := make([]byte, 32)
	_, _ = rand.Read(salt)
	start := time.Now()
	argon2.DKey([]byte("calibrate"), salt, 1, uint32(mem/1024), uint8(par), 32)
	it := uint64(target / max(time.Since(start), time.Millisecond))
	return min(max(it, 2), 100)
}

// KeepassNote is something KeepassExport says about an entry: one it left out, or fields
// of it that the export has no place for. It never holds a value.
type KeepassNote struct {
	Path string
	Note string
}

// exportedFields are the fields an export carries: the password entry's and the OTP seed.
var exportedFields = map[string]bool{"Title": true, "UserName": true, "Password": true, "URL": true, "otp": true}

// Export turns entries into an export that `autoflow pass import` reads: the entries
// prefix+name for names, or with all every entry under prefix, each called by its path
// without prefix. An entry's Password, UserName and URL become a password entry; its otp
// field, an otpauth:// link or a bare base32 seed, an OTP account of the same name. With key
// the secrets are sealed for that master key, as `autoflow pass export` writes them; without
// it they are in the clear. A name that autoflow's stores cannot hold (letters, digits, _ . -,
// starting with a letter) is an error for the whole export, so that nothing is left out
// unnoticed. Notes, other fields, attachments and history have no place in an export:
// notes name the fields left out, and the entries with neither a password nor a seed.
func (k *Keepass) Export(names []string, all bool, prefix string, key *MasterKey) (*Export, []KeepassNote, error) {
	paths := make([]string, 0, len(names))
	if all {
		existing, err := k.Names()
		if err != nil {
			return nil, nil, err
		}
		for _, p := range existing {
			if strings.HasPrefix(p, prefix) {
				paths = append(paths, p)
			}
		}
	} else {
		for _, n := range names {
			if p := prefix + n; !slices.Contains(paths, p) { // pass import refuses a name twice
				paths = append(paths, p)
			}
		}
	}
	var invalid []string
	for _, p := range paths {
		if !ValidOTPName(strings.TrimPrefix(p, prefix)) {
			invalid = append(invalid, p)
		}
	}
	if len(invalid) > 0 {
		return nil, nil, fmt.Errorf("autoflow cannot store these entries under their names (letters, digits, _ . - only, starting with a letter; no /): %s; name the entries to export, or use --prefix", strings.Join(invalid, ", "))
	}

	e := &Export{Format: ExportFormat, Passwords: []ExportPass{}, OTP: []ExportOTP{}}
	if key != nil {
		e.KeyID = key.ID()
	}
	var notes []KeepassNote
	for _, p := range paths {
		f, err := k.Entry(p)
		if err != nil {
			return nil, nil, err
		}
		name := strings.TrimPrefix(p, prefix)
		pw, seed := f["Password"], f["otp"]
		if pw == "" && seed == "" {
			notes = append(notes, KeepassNote{p, "skipped: it has neither a Password nor an otp field"})
			continue
		}
		var dropped []string
		for field, v := range f {
			if !exportedFields[field] && v != "" {
				dropped = append(dropped, field)
			}
		}
		if len(dropped) > 0 {
			sort.Strings(dropped)
			notes = append(notes, KeepassNote{p, "left out: " + strings.Join(dropped, ", ")})
		}
		if pw != "" {
			if err := CheckPassword([]byte(pw)); err != nil {
				return nil, nil, fmt.Errorf("KeePass entry %q: %w", p, err)
			}
			x := ExportPass{Name: name, User: f["UserName"], URL: f["URL"], Password: pw}
			if key != nil {
				sealed, err := key.SealPass(name, []byte(pw))
				if err != nil {
					return nil, nil, fmt.Errorf("encrypt %q: %w", name, err)
				}
				x.Password, x.Sealed = "", string(bytes.TrimSpace(sealed))
			}
			e.Passwords = append(e.Passwords, x)
		}
		if seed != "" {
			otp, err := ParseOTPInput([]byte(seed), OTPKey{Account: name})
			if err != nil {
				return nil, nil, fmt.Errorf("the OTP seed in KeePass entry %q: %w", p, err)
			}
			uri := []byte(otp.URI())
			x := ExportOTP{Name: name, Issuer: otp.Issuer, Account: otp.Account, URI: string(uri)}
			if key != nil {
				sealed, err := key.Seal(name, uri)
				if err != nil {
					Wipe(uri)
					Wipe(otp.Secret)
					return nil, nil, fmt.Errorf("encrypt %q: %w", name, err)
				}
				x.URI, x.Sealed = "", string(bytes.TrimSpace(sealed))
			}
			Wipe(uri)
			Wipe(otp.Secret)
			e.OTP = append(e.OTP, x)
		}
	}
	return e, notes, nil
}
