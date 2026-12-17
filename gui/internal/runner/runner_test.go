//go:build !windows

package runner

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func fake(t *testing.T, body string) *Runner {
	t.Helper()
	p := filepath.Join(t.TempDir(), "tool.sh")
	if err := os.WriteFile(p, []byte("#!/bin/bash\n"+body), 0o700); err != nil {
		t.Fatal(err)
	}
	return &Runner{Script: p, Config: "/etc/x.conf", Timeout: 10 * time.Second}
}

func TestFixedArguments(t *testing.T) {
	r := fake(t, `printf '%s|' "$@"; echo "trigger=$F5_CERT_PUSH_TRIGGER secret=${SECRET:-none}"; echo oops >&2; exit 4`)
	t.Setenv("SECRET", "leak")
	res, err := r.Run(context.Background(), "check", "")
	if err != nil {
		t.Fatal(err)
	}
	if got := string(res.Stdout); !strings.HasPrefix(got, "--config|/etc/x.conf|--all|--check|--json|") || !strings.Contains(got, "trigger=gui secret=none") {
		t.Errorf("stdout: %q", got)
	}
	if res.ExitCode != 4 || strings.TrimSpace(res.Stderr) != "oops" {
		t.Errorf("exit %d stderr %q", res.ExitCode, res.Stderr)
	}
	res, err = r.Run(context.Background(), "discover", "f5a")
	if err != nil || !strings.Contains(string(res.Stdout), "--discover|--f5|f5a|--json|") {
		t.Errorf("discover: %v %q", err, res.Stdout)
	}
}

func TestRefusals(t *testing.T) {
	r := fake(t, "exit 0")
	for _, bad := range []string{"", "-x", "a b", "a;b", "$(id)", "../x", "a\nb", strings.Repeat("a", 65), "--all"} {
		if _, err := r.Run(context.Background(), "discover", bad); !errors.Is(err, ErrBadName) {
			t.Errorf("target %q: %v", bad, err)
		}
	}
	if _, err := r.Run(context.Background(), "check", "f5a"); !errors.Is(err, ErrBadName) {
		t.Error("an action without a target must refuse one")
	}
	for _, a := range []string{"", "rollback", "deploy", "--all", "list --x"} {
		if _, err := r.Run(context.Background(), a, ""); !errors.Is(err, ErrBadAction) {
			t.Errorf("action %q: %v", a, err)
		}
	}
}

func TestOneSlowActionAtATime(t *testing.T) {
	r := fake(t, "sleep 1; echo '{}'")
	done := make(chan error, 1)
	go func() { _, err := r.Run(context.Background(), "check", ""); done <- err }()
	time.Sleep(300 * time.Millisecond)
	if _, err := r.Run(context.Background(), "discover", "f5a"); !errors.Is(err, ErrBusy) {
		t.Errorf("second slow action: %v", err)
	}
	if _, err := r.Run(context.Background(), "list", ""); err != nil {
		t.Errorf("a quick action must not wait: %v", err)
	}
	if err := <-done; err != nil {
		t.Error(err)
	}
}

func TestTimeoutInterruptsAndMissingScript(t *testing.T) {
	r := fake(t, `trap 'echo got-int; exit 130' INT; sleep 30 & wait`)
	r.Timeout = 500 * time.Millisecond
	res, err := r.Run(context.Background(), "list", "")
	if err != nil || !res.TimedOut || res.ExitCode != 130 || !strings.Contains(string(res.Stdout), "got-int") {
		t.Errorf("timeout: %v %+v", err, res)
	}
	r.Script = "/nonexistent/tool.sh"
	if _, err := r.Run(context.Background(), "list", ""); err == nil {
		t.Error("a missing tool must be an error")
	}
}

func TestOutputIsCapped(t *testing.T) {
	r := fake(t, `head -c 20000000 /dev/zero | tr '\0' x; echo >&2 "$(head -c 400000 /dev/zero | tr '\0' e)"`)
	res, err := r.Run(context.Background(), "list", "")
	if err != nil || len(res.Stdout) != 16<<20 || len(res.Stderr) != 256<<10 {
		t.Errorf("caps: %v stdout=%d stderr=%d", err, len(res.Stdout), len(res.Stderr))
	}
}
