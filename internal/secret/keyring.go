package secret

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"strings"
)

// Platform secret stores:
//   - macOS: the keychain, through security(1);
//   - Linux: the Secret Service (GNOME Keyring, KWallet, KeePassXC, ...), through
//     secret-tool(1) from libsecret. Items are addressed by the attributes
//     service=<service> and account=<account>.
//
// Values always travel on stdin / stdout, never in argv.

// ErrNotFound means the secret store has no matching item.
var ErrNotFound = errors.New("not found in the secret store")

// ErrUnsupportedOS means the current OS has no supported secret store.
var ErrUnsupportedOS = errors.New("no supported secret store on this OS (macOS keychain or Linux Secret Service)")

// Keyring reads and writes generic secrets in the platform store.
type Keyring struct {
	Run  Runner
	GOOS string // defaults to runtime.GOOS
	// Keychain optionally names a macOS keychain file (empty: default keychain).
	// It is not supported on Linux.
	Keychain string
	// File, when set, is a store file that takes the place of the platform store (see
	// filestore.go). Only the stores of OTP accounts and passwords set it.
	File string
}

func (k Keyring) goos() string {
	if k.GOOS == "" {
		return runtime.GOOS
	}
	return k.GOOS
}

func (k Keyring) check() error {
	if k.File != "" {
		return nil // a file works on any OS
	}
	switch k.goos() {
	case "darwin":
		return nil
	case "linux":
		if k.Keychain != "" {
			return errors.New("--keychain / keychain: <file> is macOS only; Linux uses the default Secret Service collection")
		}
		return nil
	default:
		return ErrUnsupportedOS
	}
}

func (k Keyring) kc() []string {
	if k.Keychain == "" {
		return nil
	}
	return []string{k.Keychain}
}

// Get returns the secret stored for service (and account, if not empty).
func (k Keyring) Get(ctx context.Context, service, account string) ([]byte, error) {
	if err := k.check(); err != nil {
		return nil, err
	}
	if k.File != "" {
		return fileGet(k.File, service, account)
	}
	if k.goos() == "linux" {
		args := []string{"lookup", "service", service}
		if account != "" {
			args = append(args, "account", account)
		}
		out, err := k.Run(ctx, nil, "secret-tool", args...)
		if err != nil {
			// secret-tool exits 1 without any message when nothing matches.
			var ee *ExecError
			if errors.As(err, &ee) && ee.Code == 1 && ee.Stderr == "" {
				return nil, fmt.Errorf("%w: service=%s account=%s", ErrNotFound, service, account)
			}
			return nil, fmt.Errorf("secret-tool lookup service=%s: %w", service, err)
		}
		if len(out) == 0 {
			return nil, fmt.Errorf("%w: service=%s account=%s", ErrNotFound, service, account)
		}
		return trimEOL(out), nil
	}
	args := []string{"find-generic-password", "-s", service}
	if account != "" {
		args = append(args, "-a", account)
	}
	args = append(append(args, "-w"), k.kc()...)
	out, err := k.Run(ctx, nil, "security", args...)
	if err != nil {
		if isNotFound(err) {
			return nil, fmt.Errorf("%w: service=%s account=%s", ErrNotFound, service, account)
		}
		return nil, fmt.Errorf("keychain service=%s: %w", service, err)
	}
	return trimEOL(out), nil
}

// isNotFound reports a security(1) "item not found" failure (exit code 44).
func isNotFound(err error) bool {
	if exitCode(err) == 44 {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "could not be found") || strings.Contains(msg, "exit status 44")
}
