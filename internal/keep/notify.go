package keep

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/fqix/autoflow/internal/config"
	"github.com/fqix/autoflow/internal/flow"
	"github.com/fqix/autoflow/internal/tmpl"
)

// EventTest is the event of `autoflow keep --test-notify`; it cannot be listed in notify.on.
const EventTest = "test"

const defaultNotifyTimeout = 30 * time.Second

// Notice is one notification handed to the notify command.
type Notice struct {
	Event   string
	Entry   EntryState
	Message string // one line, ready to show
}

// Send runs the config's notify command for one notice and forwards its output to out.
//
// The notice travels in environment variables, never through templates or argv, so text
// that came from a failed command cannot be parsed as shell code:
//
//	AUTOFLOW_EVENT     disabled, failed, recovered, renewed or test
//	AUTOFLOW_MESSAGE   a one-line summary, ready to show
//	AUTOFLOW_ENTRY     the entry: flow name plus params, as autoflow status shows it
//	AUTOFLOW_FLOW      the flow name
//	AUTOFLOW_STATUS    the entry's status (ok, renewed, failed, disabled, ...)
//	AUTOFLOW_REASON    why it has that status
//	AUTOFLOW_ERROR     first line of the last error, if any
//	AUTOFLOW_FAILURES  failures in a row
//	AUTOFLOW_EXPIRES   session expiry (RFC 3339), empty when unknown
func Send(ctx context.Context, cfg *config.Config, n Notice, out io.Writer) error {
	nc := cfg.Notify
	if nc == nil {
		return errors.New("the config has no notify command")
	}
	data := tmpl.Data{Vars: cfg.Vars}
	var argv []string
	if nc.Run.Shell != "" {
		sh, err := tmpl.Render(nc.Run.Shell, data)
		if err != nil {
			return fmt.Errorf("notify.run: %w", err)
		}
		argv = []string{"/bin/sh", "-c", sh}
	} else {
		var err error
		if argv, err = tmpl.RenderAll(nc.Run.Argv, data); err != nil {
			return fmt.Errorf("notify.run: %w", err)
		}
	}
	if len(argv) == 0 {
		return errors.New("notify.run is empty")
	}
	timeout := nc.Timeout.D()
	if timeout <= 0 {
		timeout = defaultNotifyTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	expires := ""
	if !n.Entry.Expires.IsZero() {
		expires = n.Entry.Expires.Format(time.RFC3339)
	}
	cmd := flow.GroupCommand(ctx, argv)
	cmd.Env = os.Environ()
	for _, kv := range [][2]string{
		{"AUTOFLOW_EVENT", n.Event},
		{"AUTOFLOW_MESSAGE", strings.Join(strings.Fields(n.Message), " ")}, // one line, whatever the error text looked like
		{"AUTOFLOW_ENTRY", n.Entry.ID},
		{"AUTOFLOW_FLOW", n.Entry.Flow},
		{"AUTOFLOW_STATUS", n.Entry.Status},
		{"AUTOFLOW_REASON", n.Entry.Reason},
		{"AUTOFLOW_ERROR", n.Entry.LastError},
		{"AUTOFLOW_FAILURES", strconv.Itoa(n.Entry.Failures)},
		{"AUTOFLOW_EXPIRES", expires},
	} {
		// exec refuses an environment with a NUL byte, and error text can come from binary output.
		cmd.Env = append(cmd.Env, kv[0]+"="+strings.ReplaceAll(kv[1], "\x00", ""))
	}
	cmd.Stdout, cmd.Stderr = out, out
	err := cmd.Run()
	if ctx.Err() == context.DeadlineExceeded {
		return fmt.Errorf("notify command timed out after %s", timeout)
	}
	if errors.Is(err, exec.ErrWaitDelay) {
		err = nil // the command itself succeeded; something it left running still holds its output
	}
	if err != nil {
		return fmt.Errorf("notify command failed: %w", err)
	}
	return nil
}

// TestNotice is the notice sent by `autoflow keep --test-notify`.
func TestNotice() Notice {
	return Notice{
		Event:   EventTest,
		Entry:   EntryState{ID: "test", Flow: "test", Status: StatusUnknown, Reason: "test notification"},
		Message: "test notification from autoflow keep",
	}
}

// announce sends the notification, if any, for what handle just did to an entry.
//
// A recovered notice only follows a disabled / failed one that was actually sent (tracked
// in Alerted, which survives restarts and --reset), so it always answers an earlier alert.
func (k *Keeper) announce(ctx context.Context, e config.KeepEntry, st *EntryState) {
	nc := k.cfg.Notify
	event, msg := "", ""
	switch st.Status {
	case StatusDisabled:
		event = config.NotifyDisabled
		msg = fmt.Sprintf("%s disabled: %s. Fix it, then run: autoflow keep --reset", st.ID, st.Reason)
	case StatusFailed:
		// handle only leaves this status after a renewal that failed in this pass.
		event = config.NotifyFailed
		msg = fmt.Sprintf("%s: %s (%d/%d failures in a row)", st.ID, st.Reason, st.Failures, e.MaxFailures)
		if st.LastError != "" && st.LastError != st.Reason {
			msg += ": " + st.LastError
		}
	case StatusOK, StatusRenewed:
		until := ""
		if !st.Expires.IsZero() {
			until = ", valid until " + st.Expires.Local().Format("2006-01-02 15:04")
		}
		switch {
		case st.Alerted && nc.Wants(config.NotifyRecovered):
			event, msg = config.NotifyRecovered, st.ID+" recovered"+until
		case st.Status == StatusRenewed:
			event, msg = config.NotifyRenewed, st.ID+" renewed"+until
		}
		st.Alerted = false
	}
	if event == "" || !nc.Wants(event) {
		return
	}
	out := &lineLog{k: k, prefix: "[" + st.ID + "] notify: "}
	err := Send(ctx, k.cfg, Notice{Event: event, Entry: *st, Message: msg}, out)
	out.flush()
	if ctx.Err() != nil && err != nil {
		return // shutting down: the command was killed with us
	}
	if err != nil {
		k.logf("🟡 [%s] %s notification not sent: %v", st.ID, event, err)
		return
	}
	if event == config.NotifyDisabled || event == config.NotifyFailed {
		st.Alerted = true
	}
	k.logf("↳ [%s] sent %s notification", st.ID, event)
}
