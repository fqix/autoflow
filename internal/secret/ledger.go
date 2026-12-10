package secret

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/fqix/autoflow/internal/lockfile"
)

// OTPLedger remembers, across processes, which OTP codes were already handed out, so two
// autoflow processes (for example parallel ssh ProxyCommands) never send the same code for
// one account: servers reject a reused code. It stores only SHA-256 hashes of the account
// identity and the code, with the time of use; entries older than ledgerTTL are dropped.
type OTPLedger struct {
	Path string
}

const ledgerTTL = 5 * time.Minute

type ledgerEntry struct {
	Code string    `json:"code"` // hex SHA-256 of identity + code
	At   time.Time `json:"at"`
}

// Claim records code for the account id and reports true, or reports false when another
// process already used the same code within ledgerTTL.
func (l OTPLedger) Claim(ctx context.Context, id string, code []byte, now time.Time) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	release, err := lockfile.Acquire(ctx, l.Path+".lock", 20*time.Millisecond, nil)
	if err != nil {
		return false, err
	}
	defer release()
	entries := map[string]ledgerEntry{}
	if b, err := os.ReadFile(l.Path); err == nil {
		_ = json.Unmarshal(b, &entries) // a corrupt ledger is replaced
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	key := hexSum([]byte(id))
	h := hexSum(append([]byte(id+"\x00"), code...))
	if e, ok := entries[key]; ok && e.Code == h && now.Sub(e.At) < ledgerTTL {
		return false, nil
	}
	entries[key] = ledgerEntry{Code: h, At: now}
	for k, e := range entries {
		if now.Sub(e.At) >= ledgerTTL {
			delete(entries, k)
		}
	}
	b, err := json.Marshal(entries)
	if err != nil {
		return false, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(l.Path), ".otp-ledger-*")
	if err != nil {
		return false, err
	}
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return false, err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmp.Name())
		return false, err
	}
	if err := os.Rename(tmp.Name(), l.Path); err != nil {
		_ = os.Remove(tmp.Name())
		return false, err
	}
	return true, nil
}

func hexSum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}
