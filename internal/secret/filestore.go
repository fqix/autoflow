package secret

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/google/renameio/v2"

	"github.com/fqix/autoflow/internal/lockfile"
)

// A store file takes the place of the platform secret store for autoflow's own entries:
// OTP accounts and passwords. It is for machines without a keychain or a Secret Service (a
// container, a server without a desktop session). Other items of the platform store, such as
// what a keychain source reads, are not in it.
//
// The file holds the values exactly as the platform store would, and only sealed ones: a
// store file is always protected by a master key, which the first entry written to it
// records. So an export from one kind of store imports into the other. Names, issuers, user
// names and URLs are in the clear, as they are next to the items of a platform store.

// StoreFileEnv names the store file.
const StoreFileEnv = "AUTOFLOW_STORE_FILE"

// ErrFileNeedsKey means an entry was to be written to a store file without a master key.
var ErrFileNeedsKey = errors.New("a store file only holds encrypted entries: give the master key in AUTOFLOW_OTP_KEY or AUTOFLOW_OTP_KEY_FILE (a new one comes from `autoflow otp key new`)")

const storeFileVersion = 1

// fileEntry is one item: the value as it would be in the platform store, and what is kept
// next to it.
type fileEntry struct {
	Value string `json:"value"`
	Meta  string `json:"meta,omitempty"`
	Label string `json:"label,omitempty"`
}

// fileDoc is the whole file: service -> account -> entry.
type fileDoc struct {
	Version int                             `json:"version"`
	Items   map[string]map[string]fileEntry `json:"items"`
}

// readStoreFile loads the file. One that does not exist yet is an empty store.
func readStoreFile(path string) (fileDoc, error) {
	doc := fileDoc{Version: storeFileVersion, Items: map[string]map[string]fileEntry{}}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return doc, nil
	}
	if err != nil {
		return doc, fmt.Errorf("store file: %w", err)
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return doc, fmt.Errorf("store file %s is damaged: %w", path, err)
	}
	if doc.Version != storeFileVersion {
		return doc, fmt.Errorf("store file %s has version %d, and this autoflow reads version %d", path, doc.Version, storeFileVersion)
	}
	if doc.Items == nil {
		doc.Items = map[string]map[string]fileEntry{}
	}
	return doc, nil
}

// updateStoreFile changes the file under a lock, so that two autoflow processes do not lose
// each other's entries, and replaces it in one step (mode 0600).
func updateStoreFile(ctx context.Context, path string, change func(*fileDoc) error) error {
	release, err := lockfile.Acquire(ctx, path+".lock", 50*time.Millisecond, nil)
	if err != nil {
		return fmt.Errorf("store file: %w", err)
	}
	defer release()
	doc, err := readStoreFile(path)
	if err != nil {
		return err
	}
	if err := change(&doc); err != nil {
		return err
	}
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	if err := writePrivate(path, append(b, '\n')); err != nil {
		return fmt.Errorf("store file: %w", err)
	}
	return nil
}

// writePrivate replaces path with data in one step, mode 0600. The data is synced to disk
// before the rename, so a crash leaves the old file or the new one, never an empty one.
//
// Not renameio.WriteFile: it keeps the mode of the file it replaces, and may put the
// temporary file in $TMPDIR.
func writePrivate(path string, data []byte) error {
	f, err := renameio.NewPendingFile(path, renameio.WithTempDir(filepath.Dir(path)), renameio.WithStaticPermissions(0o600))
	if err != nil {
		return err
	}
	defer f.Cleanup() //nolint:errcheck // does nothing after the rename
	if _, err := f.Write(data); err != nil {
		return err
	}
	return f.CloseAtomicallyReplace()
}

// fileGet returns the value of one item, or ErrNotFound.
func fileGet(path, service, account string) ([]byte, error) {
	doc, err := readStoreFile(path)
	if err != nil {
		return nil, err
	}
	e, ok := doc.Items[service][account]
	if !ok {
		return nil, fmt.Errorf("%w: %s / %s in %s", ErrNotFound, service, account, path)
	}
	return []byte(e.Value), nil
}

// The methods below are what items does when it lives in a store file.

func (s items) fileWrite(ctx context.Context, account, label, meta string, value []byte) error {
	return updateStoreFile(ctx, s.File, func(doc *fileDoc) error {
		if doc.Items[s.service] == nil {
			doc.Items[s.service] = map[string]fileEntry{}
		}
		doc.Items[s.service][account] = fileEntry{Value: string(value), Meta: meta, Label: label}
		return nil
	})
}

func (s items) fileMeta(account string) (string, bool, error) {
	doc, err := readStoreFile(s.File)
	if err != nil {
		return "", false, err
	}
	e, ok := doc.Items[s.service][account]
	return e.Meta, ok, nil
}

func (s items) fileRemove(ctx context.Context, account string) error {
	return updateStoreFile(ctx, s.File, func(doc *fileDoc) error {
		if _, ok := doc.Items[s.service][account]; !ok {
			return fmt.Errorf("%w: %s / %s in %s", ErrNotFound, s.service, account, s.File)
		}
		delete(doc.Items[s.service], account)
		return nil
	})
}

func (s items) fileList(valid func(string) bool) ([]item, error) {
	doc, err := readStoreFile(s.File)
	if err != nil {
		return nil, err
	}
	var res []item
	for account, e := range doc.Items[s.service] {
		if valid(account) {
			res = append(res, item{Name: account, Meta: e.Meta})
		}
	}
	sort.Slice(res, func(i, j int) bool { return res[i].Name < res[j].Name })
	return res, nil
}
