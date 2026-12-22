package runner

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// The training lab (lab/build-lab.sh and lab/remove-lab.sh). Like the tool's actions, a lab run is a fixed
// list of arguments: the browser only picks BIG-IPs by name, and what is passed on here comes from the
// configuration, and is still checked.

var (
	labHostRx = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.:_-]{0,252}$`)
	labUserRx = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
)

// Lab operations.
const (
	LabBuild  = "build"
	LabReset  = "reset"
	LabRemove = "remove"
)

// LabTarget is where a lab run goes: the BIG-IP (the active unit), the other unit of the pair, and how to
// log in to both.
type LabTarget struct {
	Host       string
	Peer       string // "" for a standalone BIG-IP
	Port       int
	User       string
	Key        string   // the key the tool uses; it is authorised on both units already
	KnownHosts string   // where both units' host keys are pinned
	Out        string   // the lab folder: made by build, deleted by remove
	VSIPs      []string // build: three addresses, or none for the script's own choice
}

// LabAvailable reports whether the lab scripts were found.
func (r *Runner) LabAvailable() bool {
	if r.LabDir == "" {
		return false
	}
	for _, f := range []string{"build-lab.sh", "remove-lab.sh"} {
		if fi, err := os.Stat(filepath.Join(r.LabDir, f)); err != nil || !fi.Mode().IsRegular() {
			return false
		}
	}
	return true
}

func labArgs(op string, t LabTarget) (string, []string, error) {
	if !labHostRx.MatchString(t.Host) || (t.Peer != "" && (!labHostRx.MatchString(t.Peer) || t.Peer == t.Host)) ||
		t.Port < 1 || t.Port > 65535 || !labUserRx.MatchString(t.User) || !ValidPath(t.Key) || !ValidPath(t.KnownHosts) {
		return "", nil, ErrBadParam
	}
	a := []string{"--yes", "--batch", "--host", t.Host}
	if t.Peer != "" {
		a = append(a, "--peer", t.Peer)
	}
	a = append(a, "--port", strconv.Itoa(t.Port), "--user", t.User, "--key", t.Key, "--known-hosts", t.KnownHosts)
	switch op {
	case LabBuild:
		if !ValidPath(t.Out) {
			return "", nil, ErrBadParam
		}
		a = append(a, "--no-tool-key", "--out", t.Out)
		if len(t.VSIPs) != 0 {
			if len(t.VSIPs) != 3 {
				return "", nil, ErrBadParam
			}
			for _, ip := range t.VSIPs {
				if ad, err := netip.ParseAddr(ip); err != nil || !ad.Is4() || ad.String() != ip {
					return "", nil, ErrBadParam
				}
			}
			a = append(a, "--vs-ips", strings.Join(t.VSIPs, ","))
		}
		return "build-lab.sh", a, nil
	case LabReset:
		return "remove-lab.sh", append(a, "--reset"), nil
	case LabRemove:
		// the tool's key has its own comment: no authorized_keys line is removed
		a = append(a, "--key-comment", "")
		if t.Out != "" {
			if !ValidPath(t.Out) {
				return "", nil, ErrBadParam
			}
			a = append(a, "--local", t.Out)
		}
		return "remove-lab.sh", a, nil
	}
	return "", nil, ErrBadAction
}

// LabPrecheck reports, without running anything, whether Lab would refuse the request now.
func (r *Runner) LabPrecheck(op string, t LabTarget) error {
	if !r.LabAvailable() {
		return errors.New("the lab scripts were not found")
	}
	if _, _, err := labArgs(op, t); err != nil {
		return err
	}
	unlock, err := r.lock(change)
	if err != nil {
		return err
	}
	unlock()
	return nil
}

// Lab runs build-lab.sh or remove-lab.sh. It changes BIG-IPs, so it takes the same lock as a deploy. What
// the script prints (both streams, in order) is the result's Stderr, and is copied to live as it arrives.
func (r *Runner) Lab(ctx context.Context, op string, t LabTarget, live io.Writer) (*Result, error) {
	if !r.LabAvailable() {
		return nil, errors.New("the lab scripts were not found")
	}
	script, args, err := labArgs(op, t)
	if err != nil {
		return nil, err
	}
	unlock, err := r.lock(change)
	if err != nil {
		return nil, err
	}
	defer unlock()
	ctx, cancel := context.WithTimeout(ctx, 20*time.Minute)
	defer cancel()
	path := filepath.Join(r.LabDir, script)
	cmd := exec.CommandContext(ctx, "/bin/bash", append([]string{path}, args...)...)
	cmd.Env = []string{"PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin", "HOME=" + os.Getenv("HOME"), "LC_ALL=C"}
	out := &limited{max: 256 << 10}
	var w io.Writer = out
	if live != nil {
		w = io.MultiWriter(out, live)
	}
	cmd.Stdout, cmd.Stderr = w, w
	cmd.SysProcAttr = procAttr()
	cmd.Cancel = func() error { return interrupt(cmd) }
	cmd.WaitDelay = 30 * time.Second
	res := &Result{Action: "lab-" + op, Args: append([]string{path}, args...), Started: time.Now().UTC()}
	err = cmd.Run()
	res.Finished = time.Now().UTC()
	res.Stderr = out.buf.String()
	res.TimedOut = errors.Is(ctx.Err(), context.DeadlineExceeded)
	var ee *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &ee):
		res.ExitCode = ee.ExitCode()
		if res.ExitCode < 0 {
			res.ExitCode = 130
		}
	default:
		return nil, fmt.Errorf("cannot run %s: %w", path, err)
	}
	return res, nil
}
