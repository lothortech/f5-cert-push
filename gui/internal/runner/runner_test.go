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
	res, err := r.Run(context.Background(), "check", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(res.Stdout); !strings.HasPrefix(got, "--config|/etc/x.conf|--all|--check|--json|") || !strings.Contains(got, "trigger=gui secret=none") {
		t.Errorf("stdout: %q", got)
	}
	if res.ExitCode != 4 || strings.TrimSpace(res.Stderr) != "oops" {
		t.Errorf("exit %d stderr %q", res.ExitCode, res.Stderr)
	}
	res, err = r.Run(context.Background(), "discover", Params{"bigip": "f5a"}, nil)
	if err != nil || !strings.Contains(string(res.Stdout), "--discover|--f5|f5a|--json|") {
		t.Errorf("discover: %v %q", err, res.Stdout)
	}
}

func TestRefusals(t *testing.T) {
	r := fake(t, "exit 0")
	for _, bad := range []string{"", "-x", "a b", "a;b", "$(id)", "../x", "a\nb", strings.Repeat("a", 65), "--all"} {
		if _, err := r.Run(context.Background(), "discover", Params{"bigip": bad}, nil); !errors.Is(err, ErrBadParam) {
			t.Errorf("target %q: %v", bad, err)
		}
	}
	if _, err := r.Run(context.Background(), "check", Params{"bigip": "f5a"}, nil); !errors.Is(err, ErrBadParam) {
		t.Error("an action without a target must refuse one")
	}
	for _, a := range []string{"", "--all", "list --x", "rm", "Deploy"} {
		if _, err := r.Run(context.Background(), a, nil, nil); !errors.Is(err, ErrBadAction) {
			t.Errorf("action %q: %v", a, err)
		}
	}
}

func TestOneSlowActionAtATime(t *testing.T) {
	r := fake(t, "sleep 1; echo '{}'")
	done := make(chan error, 1)
	go func() { _, err := r.Run(context.Background(), "check", nil, nil); done <- err }()
	time.Sleep(300 * time.Millisecond)
	if _, err := r.Run(context.Background(), "discover", Params{"bigip": "f5a"}, nil); !errors.Is(err, ErrBusy) {
		t.Errorf("second slow action: %v", err)
	}
	if _, err := r.Run(context.Background(), "list", nil, nil); err != nil {
		t.Errorf("a quick action must not wait: %v", err)
	}
	if err := <-done; err != nil {
		t.Error(err)
	}
}

func TestTimeoutInterruptsAndMissingScript(t *testing.T) {
	r := fake(t, `trap 'echo got-int; exit 130' INT; sleep 30 & wait`)
	r.Timeout = 500 * time.Millisecond
	res, err := r.Run(context.Background(), "list", nil, nil)
	if err != nil || !res.TimedOut || res.ExitCode != 130 || !strings.Contains(string(res.Stdout), "got-int") {
		t.Errorf("timeout: %v %+v", err, res)
	}
	r.Script = "/nonexistent/tool.sh"
	if _, err := r.Run(context.Background(), "list", nil, nil); err == nil {
		t.Error("a missing tool must be an error")
	}
}

func TestOutputIsCapped(t *testing.T) {
	r := fake(t, `head -c 20000000 /dev/zero | tr '\0' x; echo >&2 "$(head -c 400000 /dev/zero | tr '\0' e)"`)
	res, err := r.Run(context.Background(), "list", nil, nil)
	if err != nil || len(res.Stdout) != 16<<20 || len(res.Stderr) != 256<<10 {
		t.Errorf("caps: %v stdout=%d stderr=%d", err, len(res.Stdout), len(res.Stderr))
	}
}

func TestChangeActionsAndTheirArguments(t *testing.T) {
	r := fake(t, `printf '%s|' "$@"`)
	cases := []struct {
		action string
		p      Params
		want   string
	}{
		{"dryrun", Params{"dep": "www"}, "--deploy|www|--dry-run|--json|"},
		{"deploy", Params{"dep": "www"}, "--deploy|www|--json|"},
		{"backups", Params{"dep": "www"}, "--list-backups|--deploy|www|--json|"},
		{"rollback", Params{"dep": "www", "bigip": "f5a", "set": "20261217-093000"}, "--rollback|--deploy|www|--f5|f5a|--set|20261217-093000|--json|"},
		{"rename-dry", Params{"bigip": "f5a", "from": "old", "to": "/Common/new"}, "--rename-profile|old|--to|/Common/new|--f5|f5a|--dry-run|--json|"},
		{"rename", Params{"bigip": "f5a", "from": "/Common/old", "to": "new"}, "--rename-profile|/Common/old|--to|new|--f5|f5a|--json|"},
	}
	for _, c := range cases {
		res, err := r.Run(context.Background(), c.action, c.p, nil)
		if err != nil || !strings.HasSuffix(string(res.Stdout), c.want) {
			t.Errorf("%s: %v %q", c.action, err, res.Stdout)
		}
	}
	bad := []struct {
		action string
		p      Params
	}{
		{"deploy", nil}, {"deploy", Params{"dep": "-x"}}, {"deploy", Params{"dep": "a", "x": "y"}}, {"deploy", Params{"dep": "a b"}},
		{"rollback", Params{"dep": "a", "bigip": "b"}}, {"rollback", Params{"dep": "a", "set": "20261217-093000"}},
		{"rollback", Params{"dep": "a", "bigip": "b", "set": "latest"}}, {"rollback", Params{"dep": "a", "bigip": "b", "set": "20261217-09300"}},
		{"rollback", Params{"dep": "a", "bigip": "b", "set": "20261217-093000\n--all"}},
		{"rename", Params{"bigip": "f5a", "from": "-x", "to": "n"}}, {"rename", Params{"bigip": "f5a", "from": "a", "to": "/x/y/z"}},
		{"rename", Params{"bigip": "f5a", "from": "a;b", "to": "n"}}, {"rename", Params{"bigip": "f5a", "from": "a", "to": "--dry-run"}},
		{"rename", Params{"bigip": "f5a", "from": "/Common/", "to": "n"}},
	}
	for _, c := range bad {
		if _, err := r.Run(context.Background(), c.action, c.p, nil); !errors.Is(err, ErrBadParam) {
			t.Errorf("%s %v: %v", c.action, c.p, err)
		}
	}
	for _, a := range []string{"deploy", "rollback", "rename"} {
		if !Mutating(a) {
			t.Errorf("%s must count as a change", a)
		}
	}
	for _, a := range []string{"list", "check", "dryrun", "backups", "discover", "rename-dry", "validate"} {
		if Mutating(a) {
			t.Errorf("%s is read-only", a)
		}
	}
}

func TestOneChangeAtATimeAndNoReadsDuringIt(t *testing.T) {
	r := fake(t, "sleep 1; echo '{}'")
	done := make(chan error, 1)
	go func() { _, err := r.Run(context.Background(), "deploy", Params{"dep": "a"}, nil); done <- err }()
	time.Sleep(300 * time.Millisecond)
	if _, err := r.Run(context.Background(), "deploy", Params{"dep": "b"}, nil); !errors.Is(err, ErrBusy) {
		t.Errorf("second change: %v", err)
	}
	if _, err := r.Run(context.Background(), "check", nil, nil); !errors.Is(err, ErrBusy) {
		t.Errorf("a BIG-IP read during a change: %v", err)
	}
	if _, err := r.Run(context.Background(), "list", nil, nil); err != nil {
		t.Errorf("a configuration read must not wait: %v", err)
	}
	if err := <-done; err != nil {
		t.Error(err)
	}
	// and a change is refused while a read is running
	go func() { _, err := r.Run(context.Background(), "check", nil, nil); done <- err }()
	time.Sleep(300 * time.Millisecond)
	if _, err := r.Run(context.Background(), "rollback", Params{"dep": "a", "bigip": "b", "set": "20261217-093000"}, nil); !errors.Is(err, ErrBusy) {
		t.Errorf("a change during a read: %v", err)
	}
	<-done
}

func TestLiveOutput(t *testing.T) {
	r := fake(t, `echo first >&2; sleep 0.5; echo second >&2; echo '{}'`)
	var b strings.Builder
	res, err := r.Run(context.Background(), "list", nil, &b)
	if err != nil || b.String() != "first\nsecond\n" || res.Stderr != b.String() {
		t.Errorf("live: %v %q", err, b.String())
	}
}

func TestSortRefusals(t *testing.T) {
	r := fake(t, "exit 0")
	if _, _, err := r.Sort(context.Background(), "c", "/d", "/b", []string{"/t/f1"}, false); err == nil {
		t.Error("no sort script configured must be an error")
	}
	r.SortScript = r.Script
	bad := []struct {
		name, dest, bk string
		files          []string
	}{
		{"-x", "/d", "/b", []string{"/t/f1"}}, {"c", "rel/d", "/b", []string{"/t/f1"}}, {"c", "/d/../e", "/b", []string{"/t/f1"}},
		{"c", "/d", "/b", []string{"f1"}}, {"c", "/d", "/b", []string{"/t/-f1"}}, {"c", "/d", "/b", nil},
		{"c", "/d", "/b", make([]string, 11)}, {"c", "/-d", "/b", []string{"/t/f1"}},
	}
	for _, c := range bad {
		if _, _, err := r.Sort(context.Background(), c.name, c.dest, c.bk, c.files, true); !errors.Is(err, ErrBadParam) {
			t.Errorf("%+v: %v", c, err)
		}
	}
	if _, rc, err := r.Sort(context.Background(), "c", "/d", "/b", []string{"/t/f1"}, true); err != nil || rc != 0 {
		t.Errorf("a good call: %v %d", err, rc)
	}
}

func TestDraftAndValidateFile(t *testing.T) {
	r := &Runner{Script: "/bin/true", Config: "/etc/x.conf"}
	for _, p := range []Params{
		{"bigip": "a", "path": "/var/lib/x/drafts/draft-1.conf"},
		{"path": "/var/lib/x/drafts/draft-1.conf"}, // every BIG-IP
	} {
		if err := r.Precheck("draft", p); err != nil {
			t.Errorf("%v: %v", p, err)
		}
	}
	for _, p := range []Params{
		{"bigip": "a", "path": "relative.conf"}, {"bigip": "a", "path": "/x/../etc/passwd"}, {"bigip": "a", "path": "/x//y"},
		{"bigip": "a", "path": "/x/-rf"}, {"bigip": "a", "path": "/x/a b"}, {"bigip": "--all", "path": "/x/a"}, {"bigip": "a"}, {"bigip": "", "path": "/x/a"}, {"path": "/x/a b"},
		{"bigip": "a", "path": "/x/a;rm"}, {"bigip": "a", "path": "/x/a", "extra": "1"},
	} {
		if r.Precheck("draft", p) == nil {
			t.Errorf("accepted %v", p)
		}
	}
	for _, bad := range []string{"", "x.conf", "/a/../b", "/a b", "/a/-x"} {
		if _, err := r.ValidateFile(context.Background(), bad); err == nil {
			t.Errorf("ValidateFile accepted %q", bad)
		}
	}
}
