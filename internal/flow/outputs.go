package flow

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/fqix/autoflow/internal/config"
	"github.com/fqix/autoflow/internal/tmpl"
)

// Named step outputs follow GitHub Actions' $GITHUB_OUTPUT: the command appends "key=value"
// lines, or "key<<DELIM" ... "DELIM" for multi-line values, to $AUTOFLOW_OUTPUT. Unlike
// GitHub it is a pipe on fd 3, not a file, so sensitive outputs never touch the disk.
const (
	outputEnv        = "AUTOFLOW_OUTPUT=/dev/fd/3"
	outputMax        = 1 << 20 // per step
	outputDrainAfter = 500 * time.Millisecond
)

// outputPipe collects what a command writes to $AUTOFLOW_OUTPUT.
type outputPipe struct {
	r, w *os.File
	buf  bytes.Buffer
	over bool
	done chan struct{}
}

func newOutputPipe() (*outputPipe, error) {
	r, w, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	p := &outputPipe{r: r, w: w, done: make(chan struct{})}
	p.buf.Grow(64 << 10) // fewer reallocations leaving unwiped copies of sensitive values
	go func() {
		defer close(p.done)
		chunk := make([]byte, 32<<10)
		for {
			n, err := p.r.Read(chunk)
			if n > 0 {
				if p.buf.Len()+n > outputMax {
					p.over = true
				} else {
					p.buf.Write(chunk[:n])
				}
				wipe(chunk[:n])
			}
			if err != nil {
				return
			}
		}
	}()
	return p, nil
}

// closeWriter drops the parent's copy of the write end once the child has its own, so the
// reader sees EOF when the command (and anything it started) is done.
func (p *outputPipe) closeWriter() {
	if p != nil && p.w != nil {
		_ = p.w.Close()
		p.w = nil
	}
}

// collect returns what was written. It waits at most outputDrainAfter for a background
// process that inherited the pipe, then gives up on it.
func (p *outputPipe) collect() ([]byte, error) {
	p.closeWriter()
	_ = p.r.SetReadDeadline(time.Now().Add(outputDrainAfter))
	<-p.done
	_ = p.r.Close()
	if p.over {
		wipe(p.buf.Bytes())
		return nil, fmt.Errorf("$AUTOFLOW_OUTPUT is larger than %d bytes", outputMax)
	}
	return p.buf.Bytes(), nil
}

// attach makes $AUTOFLOW_OUTPUT available to cmd.
func (p *outputPipe) attach(cmd *exec.Cmd) {
	if p == nil {
		return
	}
	cmd.ExtraFiles = []*os.File{p.w}
	if cmd.Env == nil {
		cmd.Env = os.Environ()
	}
	cmd.Env = append(cmd.Env, outputEnv)
}

// startWait runs cmd, handing it the output pipe if there is one.
func startWait(cmd *exec.Cmd, p *outputPipe) error {
	p.attach(cmd)
	err := cmd.Start()
	p.closeWriter()
	if err != nil {
		return err
	}
	return cmd.Wait()
}

// parseOutputs reads GitHub-style output lines. Later values of a key replace earlier ones.
func parseOutputs(data []byte) (map[string][]byte, error) {
	out := map[string][]byte{}
	lines := strings.Split(string(data), "\n")
	for i := 0; i < len(lines); i++ {
		line := strings.TrimSuffix(lines[i], "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		eq := strings.Index(line, "=")
		if h := strings.Index(line, "<<"); h > 0 && (eq < 0 || h < eq) {
			key, delim := line[:h], line[h+2:]
			if !config.OutputKeyRe.MatchString(key) || delim == "" {
				return nil, fmt.Errorf("$AUTOFLOW_OUTPUT line %d: invalid multi-line output header", i+1)
			}
			var value []string
			closed := false
			for i++; i < len(lines); i++ {
				l := strings.TrimSuffix(lines[i], "\r")
				if l == delim {
					closed = true
					break
				}
				value = append(value, l)
			}
			if !closed {
				return nil, fmt.Errorf("$AUTOFLOW_OUTPUT: output %q has no closing delimiter", key)
			}
			out[key] = []byte(strings.Join(value, "\n"))
			continue
		}
		if eq <= 0 {
			return nil, fmt.Errorf("$AUTOFLOW_OUTPUT line %d: want key=value or key<<DELIMITER", i+1)
		}
		key := line[:eq]
		if !config.OutputKeyRe.MatchString(key) {
			return nil, fmt.Errorf("$AUTOFLOW_OUTPUT line %d: invalid output name %q", i+1, key)
		}
		out[key] = []byte(line[eq+1:])
	}
	return out, nil
}

func hasOutputs(s config.Step) bool { return len(s.Outputs)+len(s.SensitiveOutputs) > 0 }

// applyOutputs parses what the step wrote and files declared outputs on reg: ordinary ones
// in reg.Outputs, sensitive ones in reg.SecretOutputs. A declared output that is missing
// fails a step that otherwise succeeded.
func (r *Runner) applyOutputs(s config.Step, p *outputPipe, reg *tmpl.Reg, stepErr error, depth int) (*tmpl.Reg, error) {
	raw, err := p.collect()
	defer wipe(raw)
	if reg == nil {
		reg = &tmpl.Reg{Rc: -1} // the command never ran (or never exited)
	}
	if err != nil {
		return reg, errors.Join(stepErr, err)
	}
	vals, err := parseOutputs(raw)
	if err != nil {
		return reg, errors.Join(stepErr, err)
	}
	reg.Outputs, reg.SecretOutputs = map[string]string{}, map[string][]byte{}
	declared := map[string]bool{}
	for _, k := range s.Outputs {
		declared[k] = true
		if v, ok := vals[k]; ok {
			reg.Outputs[k] = string(v)
		}
	}
	for _, k := range s.SensitiveOutputs {
		declared[k] = true
		if v, ok := vals[k]; ok {
			reg.SecretOutputs[k] = v
		}
	}
	var missing []string
	for _, k := range append(append([]string{}, s.Outputs...), s.SensitiveOutputs...) {
		if _, ok := vals[k]; !ok {
			missing = append(missing, k)
		}
	}
	for k, v := range vals {
		if !declared[k] {
			r.logf(depth+1, "🟡 output %q is not declared in outputs; ignored", k)
			wipe(v)
		}
	}
	if stepErr == nil && len(missing) > 0 {
		return reg, fmt.Errorf("declared outputs not written to $AUTOFLOW_OUTPUT: %s", strings.Join(missing, ", "))
	}
	return reg, stepErr
}

// recordStep files a finished step under data.Steps (its id) and its sensitive outputs under
// data.Secret as "<id>.<key>".
func recordStep(data tmpl.Data, s config.Step, reg *tmpl.Reg, outcome string) {
	if s.ID == "" {
		return
	}
	res := data.Steps[s.ID]
	res.Outcome = outcome
	if reg != nil {
		res.Rc = reg.Rc
		if reg.Outputs != nil {
			res.Outputs = reg.Outputs
		}
		for k, v := range reg.SecretOutputs {
			key := s.ID + "." + k
			if old, ok := data.Secret[key]; ok {
				wipe(old)
			}
			data.Secret[key] = v
		}
	}
	data.Steps[s.ID] = res
}

// initSteps gives every step with an id an entry before anything runs, as GitHub does for
// steps that did not run: empty outcome, and its declared outputs as "" so templates in
// on_fail render even when the step never ran.
func initSteps(steps []config.Step) map[string]tmpl.StepResult {
	m := map[string]tmpl.StepResult{}
	for _, s := range steps {
		if s.ID == "" {
			continue
		}
		outs := map[string]string{}
		for _, k := range s.Outputs {
			outs[k] = ""
		}
		m[s.ID] = tmpl.StepResult{Outputs: outs, Rc: -1}
	}
	return m
}

// dryRunOutputs stands in for a step's outputs in dry-run.
func dryRunOutputs(s config.Step) *tmpl.Reg {
	reg := &tmpl.Reg{Outputs: map[string]string{}}
	for _, k := range s.Outputs {
		reg.Outputs[k] = "‹" + s.ID + "." + k + "›"
	}
	return reg
}

// sendRegValue returns what a send_reg sends: a sensitive register or output (Data.Secret),
// an ordinary output (<id>.<key>), or an ordinary register's output.
func sendRegValue(data tmpl.Data, name string) ([]byte, error) {
	if id, key, dotted := strings.Cut(name, "."); dotted {
		res := data.Steps[id]
		if res.Outcome == "success" {
			if v, ok := data.Secret[name]; ok {
				return append([]byte(nil), v...), nil
			}
			if v, ok := res.Outputs[key]; ok {
				return []byte(v), nil
			}
		}
		return nil, fmt.Errorf("output %s.%s has no value (step %s did not run or did not succeed)", id, key, id)
	}
	if v, ok := data.Secret[name]; ok {
		return append([]byte(nil), v...), nil
	}
	if reg, ok := data.Reg[name]; ok && !reg.Sensitive {
		return []byte(reg.Out), nil
	}
	return nil, fmt.Errorf("register %q has no value yet (an earlier step did not run or failed)", name)
}

// outputEnvFor / outputFiles hand the output pipe to a pty-run program (nil: none). env is
// the step's own environment (nil: inherit); $AUTOFLOW_OUTPUT goes last, so it always wins.
func outputEnvFor(p *outputPipe, env []string) []string {
	if p == nil {
		return env
	}
	if env == nil {
		env = os.Environ()
	}
	return append(env, outputEnv)
}

func outputFiles(p *outputPipe) []*os.File {
	if p == nil {
		return nil
	}
	return []*os.File{p.w}
}
