// Package runner runs f5-cert-push.sh with a fixed list of actions. The GUI never builds a command line
// from what a browser sent: each action maps to constant arguments, and the only value that is passed on
// (a BIG-IP name) must match the tool's own name rule. There is no shell.
package runner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"sync"
	"time"
)

var nameRx = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// ValidName reports whether s is acceptable as a BIG-IP or deployment name.
func ValidName(s string) bool { return nameRx.MatchString(s) }

var (
	ErrBadAction = errors.New("unknown action")
	ErrBadName   = errors.New("invalid name")
	ErrBusy      = errors.New("another check or discovery is already running")
)

type spec struct {
	args []string
	arg  bool // takes a BIG-IP name, passed as --f5 NAME
	slow bool // contacts BIG-IPs: one at a time
}

// actions is the whole list of what the GUI can ask the tool to do (so far).
var actions = map[string]spec{
	"list":     {args: []string{"--list"}},
	"validate": {args: []string{"--validate"}},
	"check":    {args: []string{"--all", "--check"}, slow: true},
	"discover": {args: []string{"--discover"}, arg: true, slow: true},
}

type Runner struct {
	Script  string
	Config  string
	Timeout time.Duration
	slow    sync.Mutex
}

type Result struct {
	Action   string
	Args     []string
	ExitCode int
	Stdout   []byte
	Stderr   string
	Started  time.Time
	Finished time.Time
	TimedOut bool
}

type limited struct {
	buf bytes.Buffer
	max int
}

func (l *limited) Write(p []byte) (int, error) {
	if room := l.max - l.buf.Len(); room > 0 {
		if len(p) > room {
			l.buf.Write(p[:room])
		} else {
			l.buf.Write(p)
		}
	}
	return len(p), nil // keep draining, so the child never blocks
}

// Precheck reports, without running anything, whether Run would refuse the request now.
func (r *Runner) Precheck(action, target string) error {
	sp, ok := actions[action]
	if !ok {
		return ErrBadAction
	}
	if sp.arg != (target != "") || (sp.arg && !ValidName(target)) {
		return ErrBadName
	}
	if sp.slow {
		if !r.slow.TryLock() {
			return ErrBusy
		}
		r.slow.Unlock()
	}
	return nil
}

// Run starts an action and waits for it. A non-zero exit code is a normal result (4 means out of date, for
// example); an error is returned only when the tool could not be run at all or the request was refused.
func (r *Runner) Run(ctx context.Context, action, target string) (*Result, error) {
	sp, ok := actions[action]
	if !ok {
		return nil, ErrBadAction
	}
	args := []string{"--config", r.Config}
	args = append(args, sp.args...)
	if sp.arg {
		if !ValidName(target) {
			return nil, ErrBadName
		}
		args = append(args, "--f5", target)
	} else if target != "" {
		return nil, ErrBadName
	}
	args = append(args, "--json")
	if sp.slow {
		if !r.slow.TryLock() {
			return nil, ErrBusy
		}
		defer r.slow.Unlock()
	}
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = 20 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, r.Script, args...)
	cmd.Env = []string{
		"PATH=/usr/local/bin:/usr/bin:/bin",
		"HOME=" + os.Getenv("HOME"),
		"LC_ALL=C",
		"F5_CERT_PUSH_TRIGGER=gui",
	}
	cmd.Stdin = nil
	out, errb := &limited{max: 16 << 20}, &limited{max: 256 << 10}
	cmd.Stdout, cmd.Stderr = out, errb
	cmd.SysProcAttr = procAttr()
	cmd.Cancel = func() error { return interrupt(cmd) }
	cmd.WaitDelay = 30 * time.Second // after the interrupt, the tool gets time to clean up and roll back
	res := &Result{Action: action, Args: args, Started: time.Now().UTC()}
	err := cmd.Run()
	res.Finished = time.Now().UTC()
	res.Stdout, res.Stderr = out.buf.Bytes(), errb.buf.String()
	res.TimedOut = errors.Is(ctx.Err(), context.DeadlineExceeded)
	var ee *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &ee):
		res.ExitCode = ee.ExitCode()
		if res.ExitCode < 0 { // killed by a signal
			res.ExitCode = 130
		}
	default:
		return nil, fmt.Errorf("cannot run %s: %w", r.Script, err)
	}
	return res, nil
}
