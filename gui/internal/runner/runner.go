// Package runner runs f5-cert-push.sh (and f5-cert-sort.sh) with a fixed list of actions. The GUI never
// builds a command line from what a browser sent: each action maps to constant arguments, and the values
// that are passed on (a deployment, a BIG-IP, a backup set, a profile name) must match the tool's own rules.
// There is no shell.
package runner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

var (
	nameRx    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	setRx     = regexp.MustCompile(`^[0-9]{8}-[0-9]{6}$`)
	profileRx = regexp.MustCompile(`^(/[A-Za-z0-9][A-Za-z0-9._-]{0,63}/)?[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
)

// ValidName reports whether s is acceptable as a BIG-IP, deployment or certificate name.
var pathRx = regexp.MustCompile(`^/[A-Za-z0-9._/+@=,:~-]{1,300}$`)

func ValidName(s string) bool { return nameRx.MatchString(s) }

// ValidSet reports whether s is a backup set id (a UTC time stamp).
// ValidPath is a plain absolute path of the characters the tool itself accepts.
func ValidPath(s string) bool {
	return pathRx.MatchString(s) && !strings.Contains(s, "..") && !strings.Contains(s, "//") && !strings.Contains(s, "/-")
}

func ValidSet(s string) bool { return setRx.MatchString(s) }

// ValidProfile reports whether s is a profile name: NAME or /Partition/NAME.
func ValidProfile(s string) bool { return profileRx.MatchString(s) }

var (
	ErrBadAction = errors.New("unknown action")
	ErrBadParam  = errors.New("invalid or missing parameter")
	ErrBusy      = errors.New("another run of that kind is already in progress")
)

// Params are the values an action takes, by name.
type Params map[string]string

type kind int

const (
	quick  kind = iota // reads the configuration only
	slow               // reads BIG-IPs: one at a time
	change             // changes a BIG-IP: one at a time, and not while a read is running either
)

type spec struct {
	kind kind
	// build returns the arguments after "--config FILE", or ErrBadParam.
	build func(p Params) ([]string, error)
}

func want(p Params, keys map[string]func(string) bool) error {
	if len(p) != len(keys) {
		return ErrBadParam
	}
	for k, ok := range keys {
		if v, has := p[k]; !has || !ok(v) {
			return ErrBadParam
		}
	}
	return nil
}

func fixed(kd kind, args ...string) spec {
	return spec{kind: kd, build: func(p Params) ([]string, error) {
		if len(p) != 0 {
			return nil, ErrBadParam
		}
		return args, nil
	}}
}

func withDep(kd kind, f func(dep string) []string) spec {
	return spec{kind: kd, build: func(p Params) ([]string, error) {
		if err := want(p, map[string]func(string) bool{"dep": ValidName}); err != nil {
			return nil, err
		}
		return f(p["dep"]), nil
	}}
}

func renameSpec(kd kind, dry bool) spec {
	return spec{kind: kd, build: func(p Params) ([]string, error) {
		if err := want(p, map[string]func(string) bool{"bigip": ValidName, "from": ValidProfile, "to": ValidProfile}); err != nil {
			return nil, err
		}
		a := []string{"--rename-profile", p["from"], "--to", p["to"], "--f5", p["bigip"]}
		if dry {
			a = append(a, "--dry-run")
		}
		return a, nil
	}}
}

// actions is the whole list of what the GUI can ask the tool to do.
var actions = map[string]spec{
	"list":     fixed(quick, "--list"),
	"validate": fixed(quick, "--validate"),
	"check":    fixed(slow, "--all", "--check"),
	"discover": {kind: slow, build: func(p Params) ([]string, error) {
		if err := want(p, map[string]func(string) bool{"bigip": ValidName}); err != nil {
			return nil, err
		}
		return []string{"--discover", "--f5", p["bigip"]}, nil
	}},
	"dryrun":  withDep(slow, func(d string) []string { return []string{"--deploy", d, "--dry-run"} }),
	"deploy":  withDep(change, func(d string) []string { return []string{"--deploy", d} }),
	"backups": withDep(slow, func(d string) []string { return []string{"--list-backups", "--deploy", d} }),
	"rollback": {kind: change, build: func(p Params) ([]string, error) {
		if err := want(p, map[string]func(string) bool{"dep": ValidName, "bigip": ValidName, "set": ValidSet}); err != nil {
			return nil, err
		}
		return []string{"--rollback", "--deploy", p["dep"], "--f5", p["bigip"], "--set", p["set"]}, nil
	}},
	// a draft configuration written from what is on the BIG-IP, to a new file: never the live one
	"draft": {kind: slow, build: func(p Params) ([]string, error) {
		if _, one := p["bigip"]; !one { // every BIG-IP: the tool then recognises the units of a pair
			if err := want(p, map[string]func(string) bool{"path": ValidPath}); err != nil {
				return nil, err
			}
			return []string{"--discover", "--write-config", p["path"]}, nil
		}
		if err := want(p, map[string]func(string) bool{"bigip": ValidName, "path": ValidPath}); err != nil {
			return nil, err
		}
		return []string{"--discover", "--f5", p["bigip"], "--write-config", p["path"]}, nil
	}},
	"rename-dry": renameSpec(slow, true),
	"rename":     renameSpec(change, false),
}

// Mutating reports whether the action changes a BIG-IP.
func Mutating(action string) bool { sp, ok := actions[action]; return ok && sp.kind == change }

type Runner struct {
	Script  string // f5-cert-push.sh
	Config  string
	Timeout time.Duration
	// SortScript is f5-cert-sort.sh (certificate uploads); empty means uploads are not available.
	SortScript string
	// LabDir holds build-lab.sh and remove-lab.sh (the training lab); empty means the lab is not available.
	LabDir string

	slow   sync.Mutex
	change sync.Mutex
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

// lock takes the lock for a kind of action; a change also waits for nothing: it is refused while another
// change or slow action holds a lock, so a deploy never overlaps a read of the same BIG-IPs.
func (r *Runner) lock(kd kind) (unlock func(), err error) {
	switch kd {
	case slow:
		if !r.slow.TryLock() {
			return nil, ErrBusy
		}
		return r.slow.Unlock, nil
	case change:
		if !r.change.TryLock() {
			return nil, ErrBusy
		}
		if !r.slow.TryLock() {
			r.change.Unlock()
			return nil, ErrBusy
		}
		return func() { r.slow.Unlock(); r.change.Unlock() }, nil
	}
	return func() {}, nil
}

// Precheck reports, without running anything, whether Run would refuse the request now.
func (r *Runner) Precheck(action string, p Params) error {
	sp, ok := actions[action]
	if !ok {
		return ErrBadAction
	}
	if _, err := sp.build(p); err != nil {
		return err
	}
	unlock, err := r.lock(sp.kind)
	if err != nil {
		return err
	}
	unlock()
	return nil
}

// Run starts an action and waits for it. A non-zero exit code is a normal result (4 means out of date, for
// example); an error is returned only when the tool could not be run at all or the request was refused.
// What the tool prints as text (stderr) is also copied to live as it arrives, if live is not nil.
func (r *Runner) Run(ctx context.Context, action string, p Params, live io.Writer) (*Result, error) {
	return r.run(ctx, r.Config, action, p, live)
}

// ValidateFile runs the tool's --validate on a proposed configuration file (nothing is changed anywhere).
func (r *Runner) ValidateFile(ctx context.Context, path string) (*Result, error) {
	if !ValidPath(path) {
		return nil, ErrBadParam
	}
	return r.run(ctx, path, "validate", nil, nil)
}

func (r *Runner) run(ctx context.Context, cfg, action string, p Params, live io.Writer) (*Result, error) {
	sp, ok := actions[action]
	if !ok {
		return nil, ErrBadAction
	}
	rest, err := sp.build(p)
	if err != nil {
		return nil, err
	}
	unlock, err := r.lock(sp.kind)
	if err != nil {
		return nil, err
	}
	defer unlock()
	args := append([]string{"--config", cfg}, rest...)
	args = append(args, "--json")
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
	out, errb := &limited{max: 16 << 20}, &limited{max: 256 << 10}
	cmd.Stdout = out
	if live != nil {
		cmd.Stderr = io.MultiWriter(errb, live)
	} else {
		cmd.Stderr = errb
	}
	cmd.SysProcAttr = procAttr()
	cmd.Cancel = func() error { return interrupt(cmd) }
	cmd.WaitDelay = 30 * time.Second // after the interrupt, the tool gets time to clean up and roll back
	res := &Result{Action: action, Args: args, Started: time.Now().UTC()}
	err = cmd.Run()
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

// Sort runs f5-cert-sort.sh on files that were saved by the GUI into its private scratch folder: with
// write=false it only shows what it found (--dry-run); with write=true it writes cert.pem, chain.pem and
// privkey.pem into dest, moving files already there into backupDir first (--replace). The result is text.
func (r *Runner) Sort(ctx context.Context, name, dest, backupDir string, files []string, write bool) (string, int, error) {
	if r.SortScript == "" {
		return "", 0, errors.New("certificate upload is not available: f5-cert-sort.sh was not found")
	}
	if !ValidName(name) || len(files) == 0 || len(files) > 10 {
		return "", 0, ErrBadParam
	}
	for _, p := range append([]string{dest, backupDir}, files...) {
		if !filepath.IsAbs(p) || strings.ContainsRune(p, 0) || filepath.Clean(p) != p || strings.HasPrefix(filepath.Base(p), "-") {
			return "", 0, ErrBadParam
		}
	}
	args := append([]string{name}, files...)
	// --replace in both cases, so the dry run judges the files the same way the real run will
	args = append(args, "--dest", dest, "--replace", "--backup-dir", backupDir)
	if !write {
		args = append(args, "--dry-run")
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, r.SortScript, args...)
	cmd.Env = []string{"PATH=/usr/local/bin:/usr/bin:/bin", "HOME=" + os.Getenv("HOME"), "LC_ALL=C"}
	var buf limited
	buf.max = 64 << 10
	cmd.Stdout, cmd.Stderr = &buf, &buf
	err := cmd.Run()
	rc := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		rc = ee.ExitCode()
	} else if err != nil {
		return "", 0, fmt.Errorf("cannot run %s: %w", r.SortScript, err)
	}
	return buf.buf.String(), rc, nil
}
