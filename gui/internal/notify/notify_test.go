package notify

import (
	"bufio"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type sink struct {
	mu   sync.Mutex
	msgs []Message
}

func (s *sink) add(m Message) { s.mu.Lock(); s.msgs = append(s.msgs, m); s.mu.Unlock() }
func (s *sink) events() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, m := range s.msgs {
		out = append(out, m.Event+":"+m.Alert.Key)
	}
	return out
}

func newMgr(t *testing.T) (*Manager, *sink, *time.Time) {
	t.Helper()
	m, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sk := &sink{}
	now := time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)
	m.now = func() time.Time { return now }
	m.send = sk.add
	return m, sk, &now
}

func cond(key string) Cond {
	return Cond{Key: key, Kind: KindOutdated, Severity: Warn, Title: "t " + key, Detail: "d", Hint: "h"}
}

func eq(t *testing.T, got, want []string) {
	t.Helper()
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestOneConditionIsOneAlert(t *testing.T) {
	m, sk, now := newMgr(t)
	for i := 0; i < 5; i++ { // the check sees it every 12 hours, the reminder is daily
		m.Update("check", []Cond{cond("a")})
		*now = now.Add(3 * time.Hour)
	}
	m.Close()
	if len(m.Active(true)) != 1 {
		t.Fatalf("active = %d", len(m.Active(true)))
	}
	eq(t, sk.events(), []string{"new:a"}) // 12 hours in: no reminder yet
}

func TestReminderReplacesThePreviousAlert(t *testing.T) {
	m, sk, now := newMgr(t)
	m.Update("check", []Cond{cond("a")})
	first := m.Active(true)[0]
	*now = now.Add(25 * time.Hour)
	m.Update("check", []Cond{cond("a")})
	m.Close()
	act := m.Active(true)
	if len(act) != 1 || act[0].ID == first.ID || act[0].Acked || act[0].Reminders != 1 {
		t.Fatalf("active after the reminder: %+v", act)
	}
	if !act[0].First.Equal(first.First) {
		t.Fatalf("the condition's start moved: %v", act[0].First)
	}
	h := m.History(10, true)
	if len(h) != 1 || h[0].ID != first.ID || !h[0].Acked || h[0].AckedBy == "" {
		t.Fatalf("the replaced alert should be in the history and acknowledged: %+v", h)
	}
	eq(t, sk.events(), []string{"new:a", "reminder:a"})
	if n, _ := m.Unacked(true); n != 1 {
		t.Fatalf("the banner counts %d", n)
	}
}

func TestResolvedWhenItClears(t *testing.T) {
	m, sk, now := newMgr(t)
	m.Update("check", []Cond{cond("a"), cond("b")})
	*now = now.Add(time.Hour)
	m.Update("check", []Cond{cond("b")})
	m.Close()
	if len(m.Active(true)) != 1 || m.Active(true)[0].Key != "b" {
		t.Fatalf("active: %+v", m.Active(true))
	}
	got := sk.events()
	if len(got) != 3 || got[2] != "resolved:a" {
		t.Fatalf("events: %v", got)
	}
}

func TestScopesAreIndependent(t *testing.T) {
	m, _, _ := newMgr(t)
	m.Update("check", []Cond{cond("a")})
	m.Update("runs", []Cond{cond("r")})
	m.Update("runs", nil) // a clean scan of the run records must not clear the check's alert
	m.Close()
	if a := m.Active(true); len(a) != 1 || a[0].Key != "a" {
		t.Fatalf("active: %+v", a)
	}
}

func TestAcknowledgedConditionStaysUntilItClears(t *testing.T) {
	m, sk, _ := newMgr(t)
	m.Update("check", []Cond{cond("a")})
	id := m.Active(true)[0].ID
	if !m.Ack(id, "bob", true) {
		t.Fatal("ack failed")
	}
	if n, _ := m.Unacked(true); n != 0 {
		t.Fatalf("banner after ack: %d", n)
	}
	m.Update("check", []Cond{cond("a")}) // seen again: still one alert, not sent again
	m.Close()
	if a := m.Active(true); len(a) != 1 || !a[0].Acked || a[0].AckedBy != "bob" {
		t.Fatalf("active: %+v", a)
	}
	eq(t, sk.events(), []string{"new:a"})
}

func TestEventsAreSentOnceAndLeaveOnAck(t *testing.T) {
	m, sk, now := newMgr(t)
	e := Cond{Key: "sec:lock:bob", Kind: KindSecurity, Severity: High, Title: "locked", OneShot: true}
	m.Raise(e)
	m.Raise(e) // the same event within a day is not a second alert
	*now = now.Add(48 * time.Hour)
	m.Update("check", nil) // a scan never clears an event
	m.Close()
	if a := m.Active(true); len(a) != 1 || !a[0].OneShot {
		t.Fatalf("active: %+v", a)
	}
	eq(t, sk.events(), []string{"new:sec:lock:bob"}) // no reminder for an event
	m.Ack(m.Active(true)[0].ID, "bob", true)
	if len(m.Active(true)) != 0 || len(m.History(5, true)) != 1 {
		t.Fatalf("after ack: active %d, history %d", len(m.Active(true)), len(m.History(5, true)))
	}
}

func TestRulesCanBeSwitchedOff(t *testing.T) {
	m, sk, _ := newMgr(t)
	c := m.Config()
	c.Off[KindOutdated] = true
	if err := m.SetConfig(c); err != nil {
		t.Fatal(err)
	}
	m.Update("check", []Cond{cond("a")})
	m.Close()
	if len(m.Active(true)) != 0 || len(sk.events()) != 0 {
		t.Fatalf("a switched-off rule raised %v", m.Active(true))
	}
}

func TestPersistedAndPrivate(t *testing.T) {
	dir := t.TempDir()
	m, _ := Open(dir)
	m.send = func(Message) {}
	m.Update("check", []Cond{cond("a")})
	c := m.Config()
	c.Webhook = WebhookConfig{Enabled: true, URL: "https://chat.example.net/hook/SECRET"}
	if err := m.SetConfig(c); err != nil {
		t.Fatal(err)
	}
	m.Close()
	m2, _ := Open(dir)
	if len(m2.Active(true)) != 1 || m2.Config().Webhook.URL == "" {
		t.Fatal("a restart lost the alerts or the settings")
	}
	if r := m2.Config().Redact(); r.Webhook.URL != "" || !r.WebhookSet {
		t.Fatalf("redacted: %+v", r)
	}
	if runtimeIsUnix() {
		for _, f := range []string{"alerts.json", "notify.json"} {
			if st, err := os.Stat(filepath.Join(dir, f)); err != nil || st.Mode().Perm() != 0o600 {
				t.Fatalf("%s: %v %v", f, err, st)
			}
		}
	}
}

func runtimeIsUnix() bool { return filepath.Separator == '/' }

func TestConfigValidation(t *testing.T) {
	ok := DefaultConfig()
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	bad := map[string]func(*Config){
		"expiry":      func(c *Config) { c.ExpiryDays = 1000 },
		"reminder":    func(c *Config) { c.ReminderHours = 0 },
		"check":       func(c *Config) { c.CheckHours = 500 },
		"webhook url": func(c *Config) { c.Webhook.URL = "ftp://x/y" },
		"webhook on":  func(c *Config) { c.Webhook.Enabled = true },
		"syslog":      func(c *Config) { c.Syslog.Network = "icmp" },
		"syslog addr": func(c *Config) { c.Syslog.Addr = "nohost" },
		"mail host": func(c *Config) {
			c.Email = EmailConfig{Enabled: true, Port: 25, Security: "none", From: "a@b.c", To: []string{"d@e.f"}}
		},
		"mail from": func(c *Config) {
			c.Email = EmailConfig{Enabled: true, Host: "h", Port: 25, Security: "none", From: "x", To: []string{"d@e.f"}}
		},
		"mail to": func(c *Config) {
			c.Email = EmailConfig{Enabled: true, Host: "h", Port: 25, Security: "none", From: "a@b.c"}
		},
		"mail login plain": func(c *Config) {
			c.Email = EmailConfig{Enabled: true, Host: "mail.example.net", Port: 25, Security: "none", User: "u", From: "a@b.c", To: []string{"d@e.f"}}
		},
		"mail header injection": func(c *Config) {
			c.Email = EmailConfig{Enabled: true, Host: "h", Port: 25, Security: "none", From: "a@b.c", To: []string{"d@e.f\r\nBcc: x@y.z"}}
		},
	}
	for name, f := range bad {
		c := DefaultConfig()
		f(&c)
		if c.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestWebhook(t *testing.T) {
	var got map[string]any
	var ct string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ct = r.Header.Get("Content-Type")
		b, _ := io.ReadAll(r.Body)
		json.Unmarshal(b, &got)
	}))
	defer srv.Close()
	m, _, _ := newMgr(t)
	c := m.Config()
	c.Webhook = WebhookConfig{Enabled: true, URL: srv.URL}
	if err := m.SetConfig(c); err != nil {
		t.Fatal(err)
	}
	if err := m.Test("webhook"); err != nil {
		t.Fatal(err)
	}
	if ct != "application/json" || got["event"] != "test" || !strings.Contains(got["text"].(string), "Test message") {
		t.Fatalf("content type %q, body %v", ct, got)
	}
	// an error never repeats the address (it is a secret)
	c.Webhook.URL = "http://127.0.0.1:1/SECRETPATH"
	m.SetConfig(c)
	err := m.Test("webhook")
	if err == nil || strings.Contains(err.Error(), "SECRETPATH") {
		t.Fatalf("error: %v", err)
	}
	// a redirect is not followed
	hits := 0
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++ }))
	defer target.Close()
	red := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, target.URL, http.StatusFound) }))
	defer red.Close()
	c.Webhook.URL = red.URL
	m.SetConfig(c)
	if err := m.Test("webhook"); err == nil || hits != 0 {
		t.Fatalf("redirect: err %v hits %d", err, hits)
	}
}

func TestSyslogUDPAndTCP(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer pc.Close()
	m, _, _ := newMgr(t)
	c := m.Config()
	c.Syslog = SyslogConfig{Enabled: true, Network: "udp", Addr: pc.LocalAddr().String()}
	m.SetConfig(c)
	if err := m.Test("syslog"); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	pc.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	line := string(buf[:n])
	if !strings.HasPrefix(line, "<134>1 ") || !strings.Contains(line, "f5-cert-push-gui") || strings.Count(line, "\n") != 1 {
		t.Fatalf("syslog line: %q", line)
	}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	done := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			done <- ""
			return
		}
		defer c.Close()
		s, _ := bufio.NewReader(c).ReadString('\n')
		done <- s
	}()
	c.Syslog = SyslogConfig{Enabled: true, Network: "tcp", Addr: ln.Addr().String()}
	m.SetConfig(c)
	if err := m.Test("syslog"); err != nil {
		t.Fatal(err)
	}
	if s := <-done; !strings.Contains(s, "Test message") {
		t.Fatalf("tcp line: %q", s)
	}
	// text from a condition cannot add lines
	l := syslogLine(Message{Event: "new", Time: time.Now(), Host: "h", Alert: Alert{Kind: "x", Severity: Critical, Title: "a\nb", Detail: "c\r\nd"}})
	if strings.Count(l, "\n") != 1 || !strings.HasPrefix(l, "<130>") {
		t.Fatalf("line: %q", l)
	}
}

// a minimal SMTP server: no TLS, no login
func fakeSMTP(t *testing.T) (addr string, got chan string) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { ln.Close() })
	got = make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		r := bufio.NewReader(c)
		w := func(s string) { io.WriteString(c, s+"\r\n") }
		w("220 test ESMTP")
		var data strings.Builder
		var rcpt []string
		for {
			l, err := r.ReadString('\n')
			if err != nil {
				return
			}
			up := strings.ToUpper(strings.TrimSpace(l))
			switch {
			case strings.HasPrefix(up, "EHLO"), strings.HasPrefix(up, "HELO"):
				w("250 test")
			case strings.HasPrefix(up, "MAIL"):
				w("250 ok")
			case strings.HasPrefix(up, "RCPT"):
				rcpt = append(rcpt, strings.TrimSpace(l))
				w("250 ok")
			case up == "DATA":
				w("354 go")
				for {
					d, err := r.ReadString('\n')
					if err != nil || d == ".\r\n" {
						break
					}
					data.WriteString(d)
				}
				w("250 queued")
			case up == "QUIT":
				w("221 bye")
				got <- strings.Join(rcpt, "|") + "\n" + data.String()
				return
			default:
				w("250 ok")
			}
		}
	}()
	return ln.Addr().String(), got
}

func TestEmail(t *testing.T) {
	addr, got := fakeSMTP(t)
	host, port, _ := net.SplitHostPort(addr)
	var p int
	for _, ch := range port {
		p = p*10 + int(ch-'0')
	}
	m, _, _ := newMgr(t)
	c := m.Config()
	c.Email = EmailConfig{Enabled: true, Host: host, Port: p, Security: "none", From: "f5 <f5@example.net>", To: []string{"ops@example.net", "Bob <bob@example.net>"}}
	if err := m.SetConfig(c); err != nil {
		t.Fatal(err)
	}
	if err := m.Test("email"); err != nil {
		t.Fatal(err)
	}
	s := <-got
	for _, want := range []string{"ops@example.net", "bob@example.net", "Subject: [f5-cert-push] Test message", "From: ", "Auto-Submitted: auto-generated", "Nothing is wrong."} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in:\n%s", want, s)
		}
	}
	if st := m.Statuses()["email"]; st.Err != "" || st.When.IsZero() {
		t.Fatalf("status: %+v", st)
	}
	// a title with a line break cannot add a header
	subj := (Message{Event: "new", Alert: Alert{Title: "x\r\nBcc: evil@example.net"}}).subject()
	if strings.ContainsAny(subj, "\r\n") {
		t.Fatalf("subject: %q", subj)
	}
}

func TestMessagesArriveInOrder(t *testing.T) {
	m, sk, now := newMgr(t)
	slow := m.send
	m.send = func(msg Message) {
		if msg.Event == "new" {
			time.Sleep(50 * time.Millisecond) // a slow server must not let the later messages overtake
		}
		slow(msg)
	}
	m.Update("check", []Cond{cond("a")})
	*now = now.Add(time.Hour)
	m.Update("check", nil)
	m.Close()
	eq(t, sk.events(), []string{"new:a", "resolved:a"})
}

func TestSecurityEventsAreOnlyForTheAccountRoles(t *testing.T) {
	m, _, _ := newMgr(t)
	m.Raise(Cond{Key: "sec:lock:bob", Kind: KindSecurity, Severity: High, Title: "locked", Detail: "from 203.0.113.9", OneShot: true})
	m.Update("check", []Cond{cond("a")})
	m.Close()
	if a := m.Active(false); len(a) != 1 || a[0].Kind == KindSecurity {
		t.Fatalf("a plain user sees %+v", a)
	}
	if n, _ := m.Unacked(false); n != 1 {
		t.Fatalf("the banner counts %d for a plain user", n)
	}
	if n, _ := m.Unacked(true); n != 2 {
		t.Fatalf("the banner counts %d for an account manager", n)
	}
	var sec Alert
	for _, a := range m.Active(true) {
		if a.Kind == KindSecurity {
			sec = a
		}
	}
	if m.Ack(sec.ID, "usr", false) {
		t.Fatal("a plain user acknowledged a security event by its id")
	}
	if m.AckAll("usr", false) != 1 {
		t.Fatal("acknowledge-all by a plain user should change only what they see")
	}
	if n, _ := m.Unacked(true); n != 1 {
		t.Fatalf("the security event was acknowledged by someone who cannot see it (%d left)", n)
	}
	if !m.Ack(sec.ID, "adm", true) || len(m.History(5, false)) != 0 || len(m.History(5, true)) != 1 {
		t.Fatal("an account manager could not acknowledge it, or the history leaks")
	}
}
