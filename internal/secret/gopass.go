package secret

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/gopasspw/gopass/pkg/ctxutil"
	"github.com/gopasspw/gopass/pkg/gopass"
	"github.com/gopasspw/gopass/pkg/gopass/api"

	"github.com/fqix/autoflow/internal/config"
)

// GopassEntry is the part of a gopass secret that a gopass source reads.
type GopassEntry interface {
	Password() string
	Get(key string) (string, bool)
	Body() string
}

// GopassReader reads entries of a gopass password store. The real one (see Resolver.gopass)
// embeds gopass; tests replace it.
type GopassReader interface {
	Get(ctx context.Context, name string) (GopassEntry, error)
}

// gopassAPI reads through gopass's Go API, the way the gopass command does: it uses the
// user's gopass configuration and stores, and decrypts with gpg (and gpg-agent) or with the
// age backend. The age identities are unlocked with pass when it is set (gopass_key, or the
// passphrase asked for before the flow); else by gopass's age agent, when age.agent-enabled
// is on and the gopass command started it, or through pinentry on every read. It only reads:
// nothing is written to the store and nothing is committed or pushed, so the store is never
// closed. gopass keeps its values as strings, which cannot be wiped.
type gopassAPI struct {
	// sem lets one read run at a time (gopass does not document its API as safe for
	// concurrent use). It is a slot rather than a mutex so that a caller can stop waiting.
	sem  chan struct{}
	g    *api.Gopass
	pass []byte
}

func newGopassAPI(pass []byte) *gopassAPI {
	return &gopassAPI{sem: make(chan struct{}, 1), pass: pass}
}

// quiet keeps gopass from printing (its messages go to stdout, which under `autoflow proxy`
// is the ssh stream) and from asking anything on the terminal, making a commit or using the
// network. A passphrase is still asked for through pinentry, which has its own window or tty.
func quiet(ctx context.Context) context.Context {
	ctx = ctxutil.WithHidden(ctx, true)
	ctx = ctxutil.WithInteractive(ctx, false)
	ctx = ctxutil.WithTerminal(ctx, false)
	ctx = ctxutil.WithGitCommit(ctx, false)
	return ctxutil.WithNoNetwork(ctx, true)
}

func (r *gopassAPI) Get(ctx context.Context, name string) (GopassEntry, error) {
	return untilDone(ctx, r.sem, func() (GopassEntry, error) { return r.get(quiet(ctx), name) })
}

// untilDone runs fn while it holds sem, and returns as soon as ctx is done even if fn has not:
// gopass asks for a passphrase through pinentry without a context, and a step's timeout (or
// Ctrl-C) must still end the step. fn then finishes in the background and frees sem.
func untilDone[T any](ctx context.Context, sem chan struct{}, fn func() (T, error)) (T, error) {
	var zero T
	select {
	case sem <- struct{}{}:
	case <-ctx.Done():
		return zero, fmt.Errorf("gave up waiting for another gopass read: %w", ctx.Err())
	}
	type result struct {
		v   T
		err error
	}
	done := make(chan result, 1)
	go func() {
		defer func() { <-sem }()
		v, err := fn()
		done <- result{v, err}
	}()
	select {
	case res := <-done:
		return res.v, res.err
	case <-ctx.Done():
		return zero, fmt.Errorf("gave up waiting for gopass, which may still show a passphrase prompt: %w", ctx.Err())
	}
}

func (r *gopassAPI) get(ctx context.Context, name string) (GopassEntry, error) {
	if r.g == nil {
		if len(r.pass) > 0 {
			// The age backend takes it when the store is opened.
			ctx = ctxutil.WithAgePassphrase(ctx, string(r.pass))
		}
		g, err := api.New(ctx)
		if errors.Is(err, api.ErrNotInitialized) {
			return nil, errors.New("there is no gopass password store yet: set one up with `autoflow gopass init`")
		}
		if err != nil {
			return nil, fmt.Errorf("open the gopass store: %w", err)
		}
		r.g = g
	}
	// Exists does not decrypt, so a missing entry is told apart from one that cannot be read.
	if !r.g.Exists(ctx, name) {
		return nil, fmt.Errorf("gopass has no entry %q (see gopass list)", name)
	}
	sec, err := r.g.Get(ctx, name, "latest")
	if err != nil {
		return nil, fmt.Errorf("decrypt gopass entry %q: %w (for an age store, name the secret that holds its passphrase as gopass_key, run in a terminal to be asked for it, or unlock gopass's age agent; for a gpg store, gpg-agent)", name, err)
	}
	return gopassSecret{sec}, nil
}

// gopassSecret narrows gopass.Secret to GopassEntry.
type gopassSecret struct{ s gopass.Secret }

func (g gopassSecret) Password() string              { return g.s.Password() }
func (g gopassSecret) Get(key string) (string, bool) { return g.s.Get(key) }
func (g gopassSecret) Body() string                  { return g.s.Body() }

// gopassReader returns the reader of gopass sources: r.Gopass, or the real one, made once.
func (r *Resolver) gopassReader() GopassReader {
	r.gopassMu.Lock()
	defer r.gopassMu.Unlock()
	if r.Gopass == nil {
		r.Gopass = newGopassAPI(r.GopassKey)
	}
	return r.Gopass
}

// fetchGopass reads the value of a gopass source, or with otp the current code.
func (r *Resolver) fetchGopass(ctx context.Context, g *config.GopassRef) ([]byte, error) {
	e, err := r.gopassReader().Get(ctx, g.Name)
	if err != nil {
		return nil, err
	}
	if g.OTP {
		seed, err := GopassSeed(e, g.Field)
		if err != nil {
			return nil, err
		}
		k, err := ParseOTPInput(seed, OTPKey{})
		Wipe(seed)
		if err != nil {
			return nil, fmt.Errorf("the OTP seed in gopass entry %q: %w", g.Name, err)
		}
		defer Wipe(k.Secret)
		return TOTP(k.Secret, r.Now(), k.Period, k.Digits, k.Algorithm)
	}
	if g.Field == "" {
		return []byte(e.Password()), nil
	}
	v, ok := e.Get(g.Field)
	if !ok {
		return nil, fmt.Errorf("gopass entry %q has no field %q", g.Name, g.Field)
	}
	return []byte(v), nil
}

// GopassSeed finds the OTP seed in a gopass entry the way `gopass otp` does: the field named
// field if one is given; else an otpauth field, an otpauth:// line in the body, a totp field,
// and last the password. It is an otpauth://totp/ link or a bare base32 seed. Callers must
// Wipe the result.
func GopassSeed(e GopassEntry, field string) ([]byte, error) {
	if field != "" {
		v, ok := e.Get(field)
		if !ok {
			return nil, fmt.Errorf("the gopass entry has no field %q", field)
		}
		return []byte(v), nil
	}
	if v, ok := e.Get("otpauth"); ok {
		if strings.HasPrefix(v, "//") {
			v = "otpauth:" + v // a "key: value" line cuts "otpauth://..." at the first colon
		}
		return []byte(v), nil
	}
	for line := range strings.SplitSeq(e.Body(), "\n") {
		if line = strings.TrimSpace(line); strings.HasPrefix(line, "otpauth://") {
			return []byte(line), nil
		}
	}
	if v, ok := e.Get("totp"); ok {
		return []byte(v), nil
	}
	if _, ok := e.Get("hotp"); ok {
		return nil, errors.New(`only totp is supported, not "hotp"`)
	}
	return []byte(e.Password()), nil
}
