//go:build !windows

package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lothortech/f5-cert-push/gui/internal/settings"
	"github.com/lothortech/f5-cert-push/gui/internal/users"
)

func TestAccountsPageRoles(t *testing.T) {
	e := setup(t)
	for _, who := range []struct{ n, pw string }{{"usr", pwU}, {"view", pwV}} {
		c, tok := user(t, e, who.n, who.pw)
		if r := mustGet(t, c, e.ts.URL+"/users"); r.StatusCode != 403 {
			t.Errorf("%s GET /users: %d", who.n, r.StatusCode)
		}
		if r := e.post(t, c, "/users", url.Values{"csrf": {tok}, "op": {"add"}, "name": {"x1"}, "role": {"user"}, "password": {"a long enough password!"}}); r.StatusCode != 403 {
			t.Errorf("%s POST /users: %d", who.n, r.StatusCode)
		}
		for _, p := range []string{"/settings", "/audit"} {
			if r := mustGet(t, c, e.ts.URL+p); r.StatusCode != 403 {
				t.Errorf("%s GET %s: %d", who.n, p, r.StatusCode)
			}
		}
	}
	// an admin may manage accounts but not Settings or the audit log
	c, tok := user(t, e, "adm", pwA)
	if r := mustGet(t, c, e.ts.URL+"/users"); r.StatusCode != 200 {
		t.Errorf("admin GET /users: %d", r.StatusCode)
	}
	for _, p := range []string{"/settings", "/audit"} {
		if r := mustGet(t, c, e.ts.URL+p); r.StatusCode != 403 {
			t.Errorf("admin GET %s: %d", p, r.StatusCode)
		}
	}
	if r := e.post(t, c, "/settings", url.Values{"csrf": {tok}}); r.StatusCode != 403 {
		t.Errorf("admin POST /settings: %d", r.StatusCode)
	}
}

func TestAdminCannotTouchAdminsOrManager(t *testing.T) {
	e := setup(t)
	c, tok := user(t, e, "adm", pwA)
	add := func(name, role string) int {
		return e.post(t, c, "/users", url.Values{"csrf": {tok}, "op": {"add"}, "name": {name}, "role": {role}, "password": {"a long enough password!"}}).StatusCode
	}
	if add("newadmin", "admin") == 200 {
		t.Error("an admin made an admin")
	}
	if add("newmgr", "manager") == 200 {
		t.Error("an admin made a manager")
	}
	if add("newuser", "user") != 200 {
		t.Error("an admin could not make a user")
	}
	for _, op := range []string{"password", "role", "unlock", "remove"} {
		r := e.post(t, c, "/users", url.Values{"csrf": {tok}, "op": {op}, "name": {"mgr"}, "role": {"user"}, "password": {"another long password!"}})
		if r.StatusCode == 200 {
			t.Errorf("admin %s on the manager succeeded", op)
		}
	}
	// nor themself
	if r := e.post(t, c, "/users", url.Values{"csrf": {tok}, "op": {"remove"}, "name": {"adm"}}); r.StatusCode == 200 {
		t.Error("an admin removed themself")
	}
	if _, ok := e.st.Get("mgr"); !ok {
		t.Fatal("manager gone")
	}
	if a, _ := e.st.Get("mgr"); a.Role != users.Manager {
		t.Error("manager role changed")
	}
}

func TestManagerManagesAccountsAndSessionsEnd(t *testing.T) {
	e := setup(t)
	m, tok := user(t, e, "mgr", pwM)
	u, _ := user(t, e, "usr", pwU)
	if r := mustGet(t, u, e.ts.URL+"/"); r.StatusCode != 200 {
		t.Fatal("usr not signed in")
	}
	// make an admin, promote/demote, reset a password (ends their sessions), remove
	post := func(v url.Values) *http.Response { v.Set("csrf", tok); return e.post(t, m, "/users", v) }
	if r := post(url.Values{"op": {"add"}, "name": {"boss2"}, "role": {"admin"}, "password": {"a long enough password!"}}); r.StatusCode != 200 {
		t.Fatalf("add admin: %d", r.StatusCode)
	}
	if r := post(url.Values{"op": {"role"}, "name": {"boss2"}, "role": {"viewer"}}); r.StatusCode != 200 {
		t.Fatalf("role: %d", r.StatusCode)
	}
	if a, _ := e.st.Get("boss2"); a.Role != users.Viewer {
		t.Error("role not changed")
	}
	if r := post(url.Values{"op": {"password"}, "name": {"usr"}, "password": {"brand new long password"}}); r.StatusCode != 200 {
		t.Fatalf("password: %d %s", r.StatusCode, "")
	}
	if r := mustGet(t, u, e.ts.URL+"/"); r.StatusCode != 303 {
		t.Errorf("usr still signed in after a reset: %d", r.StatusCode)
	}
	if r := post(url.Values{"op": {"password"}, "name": {"usr"}, "password": {"short"}}); r.StatusCode == 200 {
		t.Error("weak password accepted")
	}
	if r := post(url.Values{"op": {"remove"}, "name": {"boss2"}}); r.StatusCode != 200 {
		t.Fatalf("remove: %d", r.StatusCode)
	}
	if _, ok := e.st.Get("boss2"); ok {
		t.Error("not removed")
	}
	// nobody can make a second manager or change the manager
	if r := post(url.Values{"op": {"add"}, "name": {"m2"}, "role": {"manager"}, "password": {"a long enough password!"}}); r.StatusCode == 200 {
		t.Error("second manager")
	}
	log := readFile(t, filepath.Join(e.data, "audit.log"))
	for _, want := range []string{"user.add", "user.role", "user.password", "user.remove"} {
		if !strings.Contains(log, want) {
			t.Errorf("audit log lacks %s", want)
		}
	}
	if strings.Contains(log, "brand new long password") || strings.Contains(log, "a long enough password") {
		t.Error("a password reached the audit log")
	}
}

func TestOwnPasswordChange(t *testing.T) {
	e := setup(t)
	c, tok := user(t, e, "usr", pwU)
	try := func(cur, n, again string) int {
		return e.post(t, c, "/account", url.Values{"csrf": {tok}, "current": {cur}, "new": {n}, "again": {again}}).StatusCode
	}
	if try("wrong password", "a brand new password!", "a brand new password!") == 303 {
		t.Error("changed with a wrong current password")
	}
	if try(pwU, "a brand new password!", "different one entirely") == 303 {
		t.Error("changed with mismatched new passwords")
	}
	if try(pwU, "short", "short") == 303 {
		t.Error("weak password accepted")
	}
	if try(pwU, "a brand new password!", "a brand new password!") != 303 {
		t.Fatal("valid change refused")
	}
	if r := mustGet(t, c, e.ts.URL+"/"); r.StatusCode != 303 {
		t.Errorf("still signed in: %d", r.StatusCode)
	}
	c2 := client(t)
	if r := e.login(t, c2, "usr", pwU); r.StatusCode == 303 {
		t.Error("old password still works")
	}
	if r := e.login(t, c2, "usr", "a brand new password!"); r.StatusCode != 303 {
		t.Error("new password does not work")
	}
	// repeated wrong current passwords lock the account like any sign-in
	c3, tok3 := user(t, e, "view", pwV)
	for i := 0; i < users.MaxFailures+2; i++ {
		e.post(t, c3, "/account", url.Values{"csrf": {tok3}, "current": {"nope nope nope nope"}, "new": {"x"}, "again": {"x"}})
	}
	if r := e.login(t, client(t), "view", pwV); r.StatusCode == 303 {
		t.Error("guessing the current password did not count toward the lockout")
	}
}

func settingsForm(tok, host, port, allow, tls string) url.Values {
	return url.Values{"csrf": {tok}, "listen_host": {host}, "port": {port}, "allow": {allow}, "tls": {tls}, "idle": {"30"}, "max": {"12"}}
}

func TestSettingsSaveAndGuards(t *testing.T) {
	e := setup(t)
	c, tok := user(t, e, "mgr", pwM)
	if b := body(mustGet(t, c, e.ts.URL+"/settings")); !strings.Contains(b, "127.0.0.1") {
		t.Error("settings page does not show the address")
	}
	path := filepath.Join(e.data, "settings.json")
	// remote without a source, without https, and with 0.0.0.0 are all refused
	for name, v := range map[string]url.Values{
		"no source": settingsForm(tok, "192.0.2.10", "9446", "", "self-signed"),
		"no https":  settingsForm(tok, "192.0.2.10", "9446", "198.51.100.0/24", "off"),
		"any addr":  settingsForm(tok, "0.0.0.0", "9446", "198.51.100.0/24", "self-signed"),
		"all nets":  settingsForm(tok, "192.0.2.10", "9446", "0.0.0.0/0", "self-signed"),
		"bad port":  settingsForm(tok, "192.0.2.10", "99999", "198.51.100.0/24", "self-signed"),
	} {
		if r := e.post(t, c, "/settings", v); r.StatusCode == 200 {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := os.Stat(path); err == nil {
		t.Error("a refused save wrote the file")
	}
	// the manager cannot lock themself out: their own address (127.0.0.1 here) is always fine, but a
	// non-loopback client address not in the list is refused
	r := e.post(t, c, "/settings", settingsForm(tok, "192.0.2.10", "9446", "198.51.100.0/24", "self-signed"))
	if r.StatusCode != 200 {
		t.Fatalf("a valid remote setting from a loopback client: %d %s", r.StatusCode, body(r))
	}
	got, err := settings.Load(path)
	if err != nil || got.Listen != "192.0.2.10:9446" || len(got.Allow) != 1 || got.TLS != "self-signed" {
		t.Errorf("%+v %v", got, err)
	}
	// session lengths apply to new sessions at once
	v := settingsForm(tok, "127.0.0.1", "9446", "", "off")
	v.Set("idle", "5")
	v.Set("max", "1")
	if r := e.post(t, c, "/settings", v); r.StatusCode != 200 {
		t.Fatalf("back to local: %d", r.StatusCode)
	}
	if e.srv.sessions.idle != 5*time.Minute || e.srv.sessions.abs != time.Hour {
		t.Errorf("lifetimes not applied: %v %v", e.srv.sessions.idle, e.srv.sessions.abs)
	}
	v.Set("idle", "600")
	if r := e.post(t, c, "/settings", v); r.StatusCode == 200 {
		t.Error("idle longer than the longest session accepted")
	}
	if !strings.Contains(readFile(t, filepath.Join(e.data, "audit.log")), "settings.saved") {
		t.Error("no audit event for the save")
	}
}

func TestSettingsRefuseLockingOutTheManager(t *testing.T) {
	e := setup(t)
	if err := e.srv.ApplySettings(settings.Settings{Listen: "192.0.2.10:9446", Allow: []string{"198.51.100.0/24"}, TLS: "self-signed", IdleMinutes: 30, MaxHours: 12}, true); err != nil {
		t.Fatal(err)
	}
	// a request from a remote address that is allowed
	c, tok := user(t, e, "mgr", pwM)
	_ = c
	_ = tok
	h := e.srv.Handler()
	form := settingsForm("x", "192.0.2.10", "9446", "203.0.113.0/24", "self-signed")
	// sign in over the handler directly from 198.51.100.7
	rec := doFrom(h, "POST", "/login", "198.51.100.7:5555", url.Values{"user": {"mgr"}, "password": {pwM}}, nil, "")
	if rec.Code != 303 {
		t.Fatalf("remote login: %d %s", rec.Code, rec.Body.String())
	}
	cookie := rec.Result().Cookies()[0]
	dash := doFrom(h, "GET", "/", "198.51.100.7:5555", nil, cookie, "")
	m := csrfRx.FindStringSubmatch(dash.Body.String())
	if m == nil {
		t.Fatal("no csrf")
	}
	form.Set("csrf", m[1])
	rec = doFrom(h, "POST", "/settings", "198.51.100.7:5555", form, cookie, "")
	if rec.Code == 200 || !strings.Contains(rec.Body.String(), "locked out") {
		t.Errorf("a save that excludes the manager's own address was accepted: %d", rec.Code)
	}
}

// doFrom sends one request to the handler as if it came from remote.
func doFrom(h http.Handler, method, path, remote string, form url.Values, cookie *http.Cookie, xff string) *httptest.ResponseRecorder {
	var rdr *strings.Reader
	if form != nil {
		rdr = strings.NewReader(form.Encode())
	} else {
		rdr = strings.NewReader("")
	}
	r := httptest.NewRequest(method, path, rdr)
	r.RemoteAddr = remote
	r.Host = "192.0.2.10:9446"
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if cookie != nil {
		r.AddCookie(cookie)
	}
	if xff != "" {
		r.Header.Set("X-Forwarded-For", xff)
	}
	rec := httptest.NewRecorder()
	func() {
		defer func() {
			if v := recover(); v != nil && v != http.ErrAbortHandler {
				panic(v)
			} else if v != nil {
				rec.Code = -1 // the connection was cut with no answer
			}
		}()
		h.ServeHTTP(rec, r)
	}()
	return rec
}

func TestSourceGate(t *testing.T) {
	e := setup(t)
	st := settings.Settings{Listen: "192.0.2.10:9446", Allow: []string{"198.51.100.0/24"}, TLS: "self-signed", IdleMinutes: 30, MaxHours: 12}
	if err := e.srv.ApplySettings(st, true); err != nil {
		t.Fatal(err)
	}
	h := e.srv.Handler()
	if rec := doFrom(h, "GET", "/login", "198.51.100.9:1", nil, nil, ""); rec.Code != 200 {
		t.Errorf("allowed source: %d", rec.Code)
	}
	for _, bad := range []string{"203.0.113.5:1", "198.51.101.1:1", "[2001:db8::1]:1"} {
		if rec := doFrom(h, "GET", "/login", bad, nil, nil, ""); rec.Code != -1 || rec.Body.Len() != 0 {
			t.Errorf("%s got an answer: %d %q", bad, rec.Code, rec.Body.String())
		}
	}
	if !e.srv.Permit(&net_addr{"198.51.100.9:1"}) || e.srv.Permit(&net_addr{"203.0.113.5:1"}) {
		t.Error("Permit")
	}
	// X-Forwarded-For from a source that is not a trusted proxy is ignored
	if rec := doFrom(h, "GET", "/login", "203.0.113.5:1", nil, nil, "198.51.100.9"); rec.Code != -1 {
		t.Errorf("a spoofed X-Forwarded-For from an outsider got through: %d", rec.Code)
	}
	if rec := doFrom(h, "GET", "/login", "198.51.100.9:1", nil, nil, "203.0.113.5"); rec.Code != 200 {
		t.Errorf("an allowed source is judged by its own address, not the header: %d", rec.Code)
	}
	// switch to local-only: everything is let in again (loopback listener)
	if err := e.srv.ApplySettings(settings.Default(), false); err != nil {
		t.Fatal(err)
	}
	if rec := doFrom(h, "GET", "/login", "203.0.113.5:1", nil, nil, ""); rec.Code == -1 {
		t.Error("the gate is on for a loopback-only setting")
	}
}

type net_addr struct{ s string }

func (a *net_addr) Network() string { return "tcp" }
func (a *net_addr) String() string  { return a.s }

func TestTrustedProxy(t *testing.T) {
	e := setup(t)
	st := settings.Settings{Listen: "192.0.2.10:9446", Allow: []string{"198.51.100.0/24"}, TLS: "off", IdleMinutes: 30, MaxHours: 12,
		TrustedProxies: []string{"10.0.0.5"}, PublicHosts: []string{"f5gui.example.net"}}
	st.TLS = "self-signed"
	if err := e.srv.ApplySettings(st, false); err != nil {
		t.Fatal(err)
	}
	h := e.srv.Handler()
	// the proxy reports an allowed client: let in; reports a stranger: dropped; chain with another proxy
	if rec := doFrom(h, "GET", "/login", "10.0.0.5:1", nil, nil, "198.51.100.20"); rec.Code != 200 {
		t.Errorf("client behind the proxy: %d", rec.Code)
	}
	if rec := doFrom(h, "GET", "/login", "10.0.0.5:1", nil, nil, "203.0.113.5"); rec.Code != -1 {
		t.Errorf("stranger behind the proxy: %d", rec.Code)
	}
	if rec := doFrom(h, "GET", "/login", "10.0.0.5:1", nil, nil, "203.0.113.5, 198.51.100.20"); rec.Code != 200 {
		// the right-most non-proxy address is the one the proxy saw: 198.51.100.20
		t.Errorf("right-most client: %d", rec.Code)
	}
	if rec := doFrom(h, "GET", "/login", "10.0.0.5:1", nil, nil, "198.51.100.20, 203.0.113.5"); rec.Code != -1 {
		t.Errorf("a client-supplied allowed address in front must not help: %d", rec.Code)
	}
	if rec := doFrom(h, "GET", "/login", "10.0.0.5:1", nil, nil, "junk"); rec.Code != -1 {
		t.Errorf("a junk header makes the proxy itself the client, which is not an allowed source: %d", rec.Code)
	}
	// the public host name is accepted, an unknown one is not
	r := httptest.NewRequest("GET", "/login", nil)
	r.RemoteAddr, r.Host = "198.51.100.9:1", "f5gui.example.net"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if rec.Code != 200 {
		t.Errorf("public host name: %d", rec.Code)
	}
	r = httptest.NewRequest("GET", "/login", nil)
	r.RemoteAddr, r.Host = "198.51.100.9:1", "evil.example.org"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if rec.Code != http.StatusMisdirectedRequest {
		t.Errorf("unknown host: %d", rec.Code)
	}
	// X-Forwarded-Proto from the proxy marks the cookie Secure; from anyone else it does not
	login := func(remote, proto string) *http.Cookie {
		f := url.Values{"user": {"usr"}, "password": {pwU}}
		r := httptest.NewRequest("POST", "/login", strings.NewReader(f.Encode()))
		r.RemoteAddr, r.Host = remote, "f5gui.example.net"
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("X-Forwarded-For", "198.51.100.20")
		if proto != "" {
			r.Header.Set("X-Forwarded-Proto", proto)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		if cs := rec.Result().Cookies(); len(cs) > 0 {
			return cs[0]
		}
		return nil
	}
	if c := login("10.0.0.5:1", "https"); c == nil || !c.Secure {
		t.Errorf("cookie behind an https proxy: %+v", c)
	}
}

func TestAuditPage(t *testing.T) {
	e := setup(t)
	c, _ := user(t, e, "mgr", pwM)
	e.login(t, client(t), "usr", "wrong wrong wrong wrong")
	b := body(mustGet(t, c, e.ts.URL+"/audit"))
	for _, want := range []string{"login.ok", "login.failed"} {
		if !strings.Contains(b, want) {
			t.Errorf("audit page lacks %s", want)
		}
	}
	b = body(mustGet(t, c, e.ts.URL+"/audit?q=login.failed"))
	if strings.Contains(b, "login.ok") || !strings.Contains(b, "login.failed") {
		t.Error("filter does not filter")
	}
	// a hostile value in the log is escaped
	e.srv.audit.log("x", "<script>alert(1)</script>", "1.1.1.1", "d")
	if strings.Contains(body(mustGet(t, c, e.ts.URL+"/audit")), "<script>alert(1)") {
		t.Error("audit detail not escaped")
	}
}

func TestGateStaysOnWhileTheListenerIsOpen(t *testing.T) {
	e := setup(t)
	remote := settings.Settings{Listen: "192.0.2.10:9446", Allow: []string{"198.51.100.0/24"}, TLS: "self-signed", IdleMinutes: 30, MaxHours: 12}
	e.srv.ApplySettings(remote, true)
	e.srv.SetBound(&net_addr{"192.0.2.10:9446"})
	h := e.srv.Handler()
	// the manager saves "this machine only" (taking effect at the next restart): the open listener must keep
	// its limit, and an empty list must not drop it
	e.srv.ApplySettings(settings.Default(), true)
	if rec := doFrom(h, "GET", "/login", "203.0.113.5:1", nil, nil, ""); rec.Code != -1 {
		t.Errorf("a stranger got in after the settings were switched to local: %d", rec.Code)
	}
	if rec := doFrom(h, "GET", "/login", "198.51.100.9:1", nil, nil, ""); rec.Code != 200 {
		t.Errorf("an allowed source was shut out: %d", rec.Code)
	}
	// a loopback-bound server is not made remote by SetBound
	e2 := setup(t)
	e2.srv.SetBound(&net_addr{"127.0.0.1:9446"})
	if e2.srv.Bound() {
		t.Error("loopback counted as open")
	}
}

func TestAuditLongLinesDoNotHideLaterEvents(t *testing.T) {
	e := setup(t)
	c, _ := user(t, e, "mgr", pwM)
	f, _ := os.OpenFile(filepath.Join(e.data, "audit.log"), os.O_APPEND|os.O_WRONLY, 0o600)
	f.WriteString(`{"time":"x","event":"huge","detail":"` + strings.Repeat("a", 300<<10) + `"}` + "\n")
	f.Close()
	e.srv.audit.log("after.the.huge.line", "mgr", "1.1.1.1", "d")
	if b := body(mustGet(t, c, e.ts.URL+"/audit")); !strings.Contains(b, "after.the.huge.line") {
		t.Error("an event after an oversized line is hidden")
	}
	e.srv.audit.log("u", strings.Repeat("n", 5000), "a", strings.Repeat("d", 5000))
	b, _ := os.ReadFile(filepath.Join(e.data, "audit.log"))
	for _, l := range strings.Split(string(b), "\n") {
		if strings.Contains(l, `"event":"u"`) && len(l) > 2000 {
			t.Errorf("an audit line of %d bytes: fields are not capped", len(l))
		}
	}
}
