//go:build !windows

package web

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lothortech/f5-cert-push/gui/internal/notify"
)

func TestManualCheckRaisesAnAlertAndTheBanner(t *testing.T) {
	e := setup(t)
	c, tok := user(t, e, "usr", pwU)
	if b := body(mustGet(t, c, e.ts.URL+"/")); strings.Contains(b, `class="banner`) {
		t.Fatal("a banner with nothing wrong")
	}
	r := e.post(t, c, "/check", url.Values{"csrf": {tok}})
	if r.StatusCode != 303 {
		t.Fatalf("check: %d", r.StatusCode)
	}
	waitFor(t, func() bool { n, _ := e.srv.Notify.Unacked(true); return n == 1 })
	b := body(mustGet(t, c, e.ts.URL+"/notifications"))
	for _, want := range []string{"d is out of date on f5a", "What to do", "Acknowledge"} {
		if !strings.Contains(b, want) {
			t.Errorf("notifications page lacks %q", want)
		}
	}
	if d := body(mustGet(t, c, e.ts.URL+"/")); !strings.Contains(d, `class="banner sev-warn"`) || !strings.Contains(d, "1 notification needs attention") {
		t.Errorf("banner missing on the dashboard")
	}
	id := e.srv.Notify.Active(true)[0].ID
	if r := e.post(t, c, "/notifications/ack", url.Values{"csrf": {tok}, "id": {id}}); r.StatusCode != 303 {
		t.Fatalf("ack: %d", r.StatusCode)
	}
	if n, _ := e.srv.Notify.Unacked(true); n != 0 {
		t.Errorf("still %d unacknowledged", n)
	}
	if d := body(mustGet(t, c, e.ts.URL+"/")); strings.Contains(d, `class="banner`) {
		t.Errorf("banner still shown after the acknowledgement")
	}
	if !strings.Contains(readFile(t, filepath.Join(e.data, "audit.log")), `"event":"notify.ack"`) {
		t.Error("the acknowledgement is not in the audit log")
	}
}

func TestViewerSeesButCannotAcknowledge(t *testing.T) {
	e := setup(t)
	e.srv.Notify.Update("check", []notify.Cond{{Key: "k", Kind: notify.KindOutdated, Severity: notify.Warn, Title: "something"}})
	c, tok := user(t, e, "view", pwV)
	if r := mustGet(t, c, e.ts.URL+"/notifications"); r.StatusCode != 200 {
		t.Fatalf("viewer GET: %d", r.StatusCode)
	}
	b := body(mustGet(t, c, e.ts.URL+"/notifications"))
	if strings.Contains(b, `value="Acknowledge`) || strings.Contains(b, ">Acknowledge<") {
		t.Error("a read-only role is offered the button")
	}
	if r := e.post(t, c, "/notifications/ack", url.Values{"csrf": {tok}, "all": {"1"}}); r.StatusCode != 403 {
		t.Errorf("viewer ack: %d", r.StatusCode)
	}
	if n, _ := e.srv.Notify.Unacked(true); n != 1 {
		t.Error("the viewer changed the list")
	}
}

func TestLockoutAndNewAddressBecomeEvents(t *testing.T) {
	e := setup(t)
	c := client(t)
	for i := 0; i < 8; i++ {
		e.login(t, c, "mgr", "wrong password here")
	}
	var found bool
	for _, a := range e.srv.Notify.Active(true) {
		if a.Kind == notify.KindSecurity && strings.Contains(a.Title, "mgr is locked out") && a.OneShot {
			found = true
		}
	}
	if !found {
		t.Fatalf("no lockout alert: %+v", e.srv.Notify.Active(true))
	}
	// an unknown name never makes an alert (nobody is locked)
	for i := 0; i < 8; i++ {
		e.login(t, client(t), "nobody-"+string(rune('a'+i)), "x")
	}
	for _, a := range e.srv.Notify.Active(true) {
		if strings.Contains(a.Title, "nobody") {
			t.Errorf("alert for an unknown user: %+v", a)
		}
	}
}

func TestNotificationSettingsAreTheManagersAndKeepSecrets(t *testing.T) {
	e := setup(t)
	for _, who := range []struct{ n, pw string }{{"adm", pwA}, {"usr", pwU}, {"view", pwV}} {
		c, tok := user(t, e, who.n, who.pw)
		if r := mustGet(t, c, e.ts.URL+"/notifications/settings"); r.StatusCode != 403 {
			t.Errorf("%s GET: %d", who.n, r.StatusCode)
		}
		if r := e.post(t, c, "/notifications/settings", url.Values{"csrf": {tok}}); r.StatusCode != 403 {
			t.Errorf("%s POST: %d", who.n, r.StatusCode)
		}
		if r := e.post(t, c, "/notifications/test", url.Values{"csrf": {tok}, "channel": {"webhook"}}); r.StatusCode != 403 {
			t.Errorf("%s test: %d", who.n, r.StatusCode)
		}
	}
	var got map[string]any
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		json.Unmarshal(b, &got)
	}))
	defer hook.Close()
	c, tok := user(t, e, "mgr", pwM)
	form := url.Values{"csrf": {tok}, "expiry_days": {"30"}, "reminder_hours": {"12"}, "check_hours": {"6"},
		"webhook_on": {"on"}, "webhook_url": {hook.URL + "/SECRET-TOKEN"}, "syslog_net": {"udp"}, "syslog_addr": {"127.0.0.1:514"},
		"email_port": {"587"}, "email_sec": {"starttls"}, "rule_deploy": {"on"}, "rule_expiry": {"on"}}
	r := e.post(t, c, "/notifications/settings", form)
	b := body(r)
	if r.StatusCode != 200 || !strings.Contains(b, "Saved") {
		t.Fatalf("save: %d %s", r.StatusCode, b)
	}
	if strings.Contains(b, "SECRET-TOKEN") || strings.Contains(body(mustGet(t, c, e.ts.URL+"/notifications/settings")), "SECRET-TOKEN") {
		t.Error("the webhook address is shown again")
	}
	cfg := e.srv.Notify.Config()
	if cfg.ExpiryDays != 30 || cfg.ReminderHours != 12 || cfg.CheckHours != 6 || !cfg.Webhook.Enabled || !cfg.Off[notify.KindOutdated] || cfg.Off[notify.KindDeploy] {
		t.Fatalf("config: %+v", cfg)
	}
	// saving again with the secret field empty keeps the secret
	form.Set("webhook_url", "")
	e.post(t, c, "/notifications/settings", form)
	if !strings.HasSuffix(e.srv.Notify.Config().Webhook.URL, "SECRET-TOKEN") {
		t.Error("an empty field erased the secret")
	}
	// the test button
	r = e.post(t, c, "/notifications/test", url.Values{"csrf": {tok}, "channel": {"webhook"}})
	if !strings.Contains(body(r), "test message was sent") || got["event"] != "test" {
		t.Errorf("test: %v", got)
	}
	// a bad value is refused and nothing is changed
	form.Set("expiry_days", "9999")
	if r := e.post(t, c, "/notifications/settings", form); r.StatusCode != 400 {
		t.Errorf("bad value: %d", r.StatusCode)
	}
	if e.srv.Notify.Config().ExpiryDays != 30 {
		t.Error("a refused save changed the settings")
	}
	// an unknown channel
	if r := e.post(t, c, "/notifications/test", url.Values{"csrf": {tok}, "channel": {"carrier-pigeon"}}); r.StatusCode != 400 {
		t.Errorf("unknown channel: %d", r.StatusCode)
	}
}

func TestRunRecordsRaiseAndClearDeploymentAlerts(t *testing.T) {
	e := setup(t)
	runs := filepath.Join(filepath.Dir(e.data), "backups", "_runs")
	write := func(name, mode, started, result string) {
		os.WriteFile(filepath.Join(runs, name), []byte(`{"schema":1,"mode":"`+mode+`","trigger":"certbot","user":"root","started":"`+started+`","exit_code":1,"status":"failed","results":[{"deployment":"d","bigip":"f5a","result":"`+result+`","exit_code":1,"message":"boom"}]}`), 0o600)
	}
	now := time.Now().UTC()
	write("20261218T100000Z-1.json", "deploy", now.Add(-2*time.Hour).Format(time.RFC3339), "ROLLED_BACK")
	e.srv.scanRuns(context.Background())
	act := e.srv.Notify.Active(true)
	if len(act) != 1 || act[0].Key != "run:d@f5a" || act[0].Severity != notify.High || !strings.Contains(act[0].Detail, "certbot") {
		t.Fatalf("after a failed deploy: %+v", act)
	}
	e.srv.scanRuns(context.Background()) // seen again: still one
	if len(e.srv.Notify.Active(true)) != 1 {
		t.Fatal("a second scan made a second alert")
	}
	write("20261218T110000Z-2.json", "deploy", now.Add(-time.Hour).Format(time.RFC3339), "UPDATED")
	e.srv.scanRuns(context.Background())
	if len(e.srv.Notify.Active(true)) != 0 {
		t.Fatalf("a later success did not clear it: %+v", e.srv.Notify.Active(true))
	}
	if len(e.srv.Notify.History(5, true)) != 1 {
		t.Error("the resolved alert is not in the history")
	}
}

func TestScheduledCheckFeedsTheList(t *testing.T) {
	e := setup(t)
	if !e.srv.runScheduled(context.Background()) {
		t.Fatal("the scheduled check did not run")
	}
	act := e.srv.Notify.Active(true)
	if len(act) != 1 || act[0].Key != "check:d@f5a:outdated" {
		t.Fatalf("active: %+v", act)
	}
	if !strings.Contains(readFile(t, filepath.Join(e.data, "audit.log")), `"user":"scheduler"`) {
		t.Error("the scheduled run is not marked as the scheduler's in the audit log")
	}
	if e.srv.loadLastCheck() == nil {
		t.Error("the scheduled check is not kept as the last check")
	}
}

func waitFor(t *testing.T, f func() bool) {
	t.Helper()
	for i := 0; i < 100; i++ {
		if f() {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("timed out waiting")
}

func TestSecurityAlertsStayWithTheAccountRoles(t *testing.T) {
	e := setup(t)
	e.srv.Notify.Raise(notify.Cond{Key: "sec:x", Kind: notify.KindSecurity, Severity: notify.High, OneShot: true,
		Title: "The account bob is locked out", Detail: "Last attempt from 203.0.113.9"})
	for _, who := range []struct {
		n, pw string
		sees  bool
	}{{"usr", pwU, false}, {"view", pwV, false}, {"adm", pwA, true}, {"mgr", pwM, true}} {
		c, _ := user(t, e, who.n, who.pw)
		b := body(mustGet(t, c, e.ts.URL+"/notifications"))
		if seen := strings.Contains(b, "203.0.113.9"); seen != who.sees {
			t.Errorf("%s: sees the security alert = %v, want %v", who.n, seen, who.sees)
		}
		d := body(mustGet(t, c, e.ts.URL+"/"))
		if banner := strings.Contains(d, `class="banner`); banner != who.sees {
			t.Errorf("%s: banner = %v, want %v", who.n, banner, who.sees)
		}
	}
}
