package secret

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
)

// Environment variables that provide the OTP master key. The key itself (or the path of a
// file holding it) comes from outside autoflow: a password manager, a CI secret, a mounted
// credential. MasterKeyNewEnv names the replacement key for `otp key rotate`.
const (
	MasterKeyEnv        = "AUTOFLOW_OTP_KEY"
	MasterKeyFileEnv    = "AUTOFLOW_OTP_KEY_FILE"
	MasterKeyNewEnv     = "AUTOFLOW_OTP_KEY_NEW"
	MasterKeyNewFileEnv = "AUTOFLOW_OTP_KEY_NEW_FILE"
)

// A master key is written as masterKeyPrefix followed by 32 random bytes in unpadded
// URL-safe base64. The prefix makes a leaked key recognisable (to people and to secret
// scanners) and lets a wrong value be told apart from a damaged one.
const (
	masterKeyPrefix = "afk1_"
	masterKeyLen    = 32
)

// sealedPrefix starts the stored value of an account encrypted with a master key:
// sealedPrefix + unpadded base64 of nonce || ciphertext || tag (AES-256-GCM).
const sealedPrefix = "autoflow-otp-v1:"

// passSealedPrefix starts the stored value of a password entry, in the same encoding. A
// password is never stored without a master key, so there is no plain form.
const passSealedPrefix = "autoflow-pass-v1:"

// ErrBadMasterKey means the text is not a master key. It never includes the text.
var ErrBadMasterKey = errors.New("not a valid OTP master key (expected " + masterKeyPrefix + "... as printed by `autoflow otp key new`)")

// errOpen means a sealed value does not decrypt: another key, or changed data.
var errOpen = errors.New("cannot decrypt")

// MasterKey encrypts every OTP account of a store. With a master key in use the secret
// store holds ciphertext only, so reading an item around autoflow yields nothing usable,
// and every operation that needs a seed proves possession of the key by decrypting.
type MasterKey struct {
	raw []byte
}

// NewMasterKey returns a fresh random key.
func NewMasterKey() (*MasterKey, error) {
	k := &MasterKey{raw: make([]byte, masterKeyLen)}
	if _, err := rand.Read(k.raw); err != nil {
		return nil, err
	}
	return k, nil
}

// ParseMasterKey reads a key in its text form; surrounding space is ignored.
func ParseMasterKey(text []byte) (*MasterKey, error) {
	text = bytes.TrimSpace(text)
	if !bytes.HasPrefix(text, []byte(masterKeyPrefix)) {
		return nil, ErrBadMasterKey
	}
	body := text[len(masterKeyPrefix):]
	raw := make([]byte, base64.RawURLEncoding.DecodedLen(len(body)))
	n, err := base64.RawURLEncoding.Decode(raw, body)
	if err != nil || n != masterKeyLen {
		Wipe(raw)
		return nil, ErrBadMasterKey
	}
	return &MasterKey{raw: raw[:n]}, nil
}

// Text returns the key in its text form. It is the secret: show it once, never log it.
func (k *MasterKey) Text() []byte {
	out := make([]byte, len(masterKeyPrefix)+base64.RawURLEncoding.EncodedLen(len(k.raw)))
	copy(out, masterKeyPrefix)
	base64.RawURLEncoding.Encode(out[len(masterKeyPrefix):], k.raw)
	return out
}

// String keeps the key out of logs when a MasterKey is printed by accident.
func (k *MasterKey) String() string {
	if k == nil {
		return "MasterKey(none)"
	}
	return "MasterKey(" + k.ID() + ")"
}

// Wipe zeroes the key.
func (k *MasterKey) Wipe() {
	if k != nil {
		Wipe(k.raw)
	}
}

// derive returns 32 bytes bound to the key and to info.
func (k *MasterKey) derive(info string) []byte {
	out, err := hkdf.Key(sha256.New, k.raw, nil, info, 32)
	if err != nil {
		panic("hkdf: " + err.Error()) // only for an impossible output length
	}
	return out
}

// ID identifies the key without revealing it: stored next to the accounts, it tells a
// missing key from a wrong one, and it is safe to show.
func (k *MasterKey) ID() string {
	d := k.derive("autoflow-otp/v1/key-id")
	defer Wipe(d)
	return hex.EncodeToString(d[:8])
}

// The two kinds of entry a master key protects. Each has its own key derivation, additional
// data and stored prefix, so a value of one kind never opens as the other: an OTP account
// moved into the password entry of the same name must not be typed at a password prompt.
var (
	otpDomain  = sealDomain{prefix: sealedPrefix, info: "autoflow-otp/v1/account/", aad: "autoflow-otp/v1\x00"}
	passDomain = sealDomain{prefix: passSealedPrefix, info: "autoflow-pass/v1/entry/", aad: "autoflow-pass/v1\x00"}
)

type sealDomain struct {
	prefix string // starts the stored value
	info   string // HKDF info, followed by the entry name
	aad    string // additional data, followed by the entry name
}

// aead returns the cipher for one entry. Each entry has its own key, derived from the
// master key and the entry name, and the name is authenticated as well: a value moved to
// another entry does not open.
func (k *MasterKey) aead(d sealDomain, name string) (cipher.AEAD, []byte) {
	key := k.derive(d.info + name)
	defer Wipe(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		panic("aes: " + err.Error())
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		panic("gcm: " + err.Error())
	}
	return gcm, []byte(d.aad + name)
}

func (k *MasterKey) seal(d sealDomain, name string, plain []byte) ([]byte, error) {
	gcm, aad := k.aead(d, name)
	buf := make([]byte, gcm.NonceSize(), gcm.NonceSize()+len(plain)+gcm.Overhead())
	if _, err := rand.Read(buf); err != nil {
		return nil, err
	}
	buf = gcm.Seal(buf, buf[:gcm.NonceSize()], plain, aad)
	out := make([]byte, len(d.prefix)+base64.RawStdEncoding.EncodedLen(len(buf)))
	copy(out, d.prefix)
	base64.RawStdEncoding.Encode(out[len(d.prefix):], buf)
	return out, nil
}

func (k *MasterKey) open(d sealDomain, name string, sealed []byte) ([]byte, error) {
	if !d.is(sealed) {
		return nil, errOpen
	}
	body := bytes.TrimSpace(sealed)[len(d.prefix):]
	buf := make([]byte, base64.RawStdEncoding.DecodedLen(len(body)))
	n, err := base64.RawStdEncoding.Decode(buf, body)
	gcm, aad := k.aead(d, name)
	if err != nil || n < gcm.NonceSize()+gcm.Overhead() {
		return nil, errOpen
	}
	buf = buf[:n]
	plain, err := gcm.Open(nil, buf[:gcm.NonceSize()], buf[gcm.NonceSize():], aad)
	if err != nil {
		return nil, errOpen
	}
	return plain, nil
}

func (d sealDomain) is(v []byte) bool {
	return bytes.HasPrefix(bytes.TrimSpace(v), []byte(d.prefix))
}

// Seal encrypts plain for the OTP account name.
func (k *MasterKey) Seal(name string, plain []byte) ([]byte, error) {
	return k.seal(otpDomain, name, plain)
}

// Open decrypts a value sealed for the OTP account name. It fails for another key, another
// account, or data that was changed. Callers must Wipe the result.
func (k *MasterKey) Open(name string, sealed []byte) ([]byte, error) {
	return k.open(otpDomain, name, sealed)
}

// SealPass encrypts a password for the entry name.
func (k *MasterKey) SealPass(name string, plain []byte) ([]byte, error) {
	return k.seal(passDomain, name, plain)
}

// OpenPass decrypts a password sealed for the entry name; see Open.
func (k *MasterKey) OpenPass(name string, sealed []byte) ([]byte, error) {
	return k.open(passDomain, name, sealed)
}

// IsSealed reports whether a stored value is an OTP account encrypted with a master key.
func IsSealed(v []byte) bool { return otpDomain.is(v) }

// IsSealedPass reports whether a stored value is a password encrypted with a master key.
func IsSealedPass(v []byte) bool { return passDomain.is(v) }
