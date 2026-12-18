package web

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/lothortech/f5-cert-push/gui/internal/notify"
)

func keys(cs []notify.Cond) string {
	var k []string
	for _, c := range cs {
		k = append(k, c.Key+"/"+c.Severity)
	}
	return strings.Join(k, " ")
}

func TestCheckConds(t *testing.T) {
	env := &Envelope{Schema: 1, ExitCode: 4, Results: []Result{
		{Deployment: "d", Bigip: "f5a", Result: "OUTDATED", Message: "older"},
		{Deployment: "d", Bigip: "f5b", Result: "UPTODATE"},
		{Deployment: "e", Bigip: "f5a", Result: "NOT_SYNCED", Message: "dg out of sync"},
		{Deployment: "g", Bigip: "f5c", Result: "FAILED", Message: "cannot connect"},
	}}
	got := keys(checkConds(env, ""))
	for _, want := range []string{"check:d@f5a:outdated/warn", "check:e@f5a:sync/warn", "check:g@f5c:unreachable/high"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %s in %q", want, got)
		}
	}
	if strings.Contains(got, "f5b") {
		t.Errorf("an up-to-date BIG-IP raised: %q", got)
	}
	// no answer from the tool, and a configuration the tool refuses, are alerts of their own
	for name, e := range map[string]*Envelope{"nil": nil, "usage": {Schema: 1, ExitCode: 2, Errors: []string{"bad setting"}}, "schema": {Schema: 9}} {
		if g := keys(checkConds(e, "boom")); g != "check:tool/high" {
			t.Errorf("%s: %q", name, g)
		}
	}
	if g := keys(checkConds(&Envelope{Schema: 1}, "")); g != "" {
		t.Errorf("a clean check raised %q", g)
	}
}

func TestValidateConds(t *testing.T) {
	d := func(n int) *int { return &n }
	env := &Envelope{Schema: 1, Certs: []CertInfo{
		{Name: "far", Status: "ok", DaysLeft: d(90)},
		{Name: "soon", Status: "ok", DaysLeft: d(15), NotAfter: "2027-01-02"},
		{Name: "week", Status: "ok", DaysLeft: d(3)},
		{Name: "gone", Status: "ok", DaysLeft: d(-2)},
		{Name: "broken", Status: "fail"},
		{Name: "skipped", Status: "not_checked"},
	}}
	got := keys(validateConds(env, 21))
	for _, want := range []string{"expiry:soon/warn", "expiry:week/high", "expiry:gone/critical", "expiry:broken:unreadable/high"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %s in %q", want, got)
		}
	}
	if strings.Contains(got, "far") || strings.Contains(got, "skipped") {
		t.Errorf("too much: %q", got)
	}
	if g := keys(validateConds(env, 0)); strings.Contains(g, "soon") {
		t.Errorf("the rule is off but raised %q", g)
	}
	if g := keys(validateConds(env, 10)); strings.Contains(g, "soon") || !strings.Contains(g, "week") {
		t.Errorf("a changed limit: %q", g)
	}
}

func TestRunConds(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	rec := func(mode, started, dep, bigip, result string) RunRecord {
		return RunRecord{Schema: 1, Mode: mode, Trigger: "cron", User: "root", Started: started, Results: []Result{{Deployment: dep, Bigip: bigip, Result: result, Message: "m"}}}
	}
	recs := []RunRecord{ // newest first
		rec("deploy", "2026-12-18T10:00:00Z", "a", "f5a", "CRITICAL"),
		rec("check", "2026-12-18T09:00:00Z", "b", "f5a", "FAILED"), // a check is not a deployment
		rec("deploy", "2026-12-18T08:00:00Z", "c", "f5a", "UPDATED"),
		rec("deploy", "2026-12-17T08:00:00Z", "c", "f5a", "FAILED"), // older: already put right
		rec("deploy", "2026-12-17T07:00:00Z", "d", "f5a", "ROLLED_BACK"),
		rec("rollback", "2026-12-17T06:00:00Z", "e", "f5a", "FAILED_CHANGED"),
		rec("deploy", "2026-12-17T05:00:00Z", "f", "f5a", "LOCKED"),
		rec("deploy", "2026-12-01T05:00:00Z", "old", "f5a", "FAILED"), // too old to matter
		rec("deploy", "2026-12-16T05:00:00Z", "d", "f5a", "UPDATED"),  // older than the failure of d: ignored
	}
	got := keys(runConds(recs, now))
	for _, want := range []string{"run:a@f5a/critical", "run:d@f5a/high", "run:e@f5a/high", "run:f@f5a/warn"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %s in %q", want, got)
		}
	}
	for _, not := range []string{"b@", "c@", "old@"} {
		if strings.Contains(got, "run:"+not) {
			t.Errorf("%s raised: %q", not, got)
		}
	}
}

func TestReadRunsCountsWhatItCannotRead(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs file modes that a non-root user respects")
	}
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "_runs"), 0o700)
	os.WriteFile(filepath.Join(dir, "_runs", "20261218T100000Z-1.json"), []byte(`{"schema":1,"mode":"deploy"}`), 0o600)
	os.WriteFile(filepath.Join(dir, "_runs", "20261218T110000Z-2.json"), []byte(`{"schema":1,"mode":"deploy"}`), 0o000)
	os.WriteFile(filepath.Join(dir, "_runs", "20261218T120000Z-3.json"), []byte(`not json`), 0o600)
	recs, bad := readRuns(dir, 10)
	if len(recs) != 1 || bad != 1 {
		t.Fatalf("recs %d unreadable %d", len(recs), bad)
	}
	if _, bad := readRuns(filepath.Join(dir, "missing"), 10); bad != 0 {
		t.Fatalf("a missing folder is not unreadable files: %d", bad)
	}
}
