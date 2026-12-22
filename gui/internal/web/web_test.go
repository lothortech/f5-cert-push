//go:build !windows

package web

import (
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/lothortech/f5-cert-push/gui/internal/runner"
	"github.com/lothortech/f5-cert-push/gui/internal/users"
)

const listJSON = `{"schema":1,"action":"list","exit_code":0,"status":"ok","errors":[],"warnings":[],
"deployments":[{"name":"www<script>alert(1)</script>","enabled":true,"env":"prod","certificate":"c","prefix":"p","bigips":[{"name":"f5a","host":"10.0.0.1"}],"profiles":["www"],"server_profiles":[],"verify":[]},
{"name":"d","enabled":true,"env":"prod","certificate":"c","prefix":"p","bigips":[{"name":"f5a","host":"10.0.0.1"}],"profiles":["www"],"server_profiles":[],"verify":[]},
{"name":"bad","enabled":true,"env":"prod","certificate":"c","prefix":"p","bigips":[{"name":"f5a","host":"10.0.0.1"}],"profiles":["www"],"server_profiles":[],"verify":[]},
{"name":"off","enabled":false,"env":"prod","certificate":"c","prefix":"p","bigips":[],"profiles":[],"server_profiles":[],"verify":[]}],
"all_bigips":[{"name":"f5a","host":"10.0.0.1","port":22,"user":"root","partition":"Common"}],
"certs":[{"name":"c","cert":"DESTDIR/cert.pem","key":"DESTDIR/privkey.pem","chain":"DESTDIR/chain.pem","fullchain":"","le_dir":""},
{"name":"odd","cert":"DESTDIR/my.crt","key":"DESTDIR/my.key","chain":"","fullchain":"","le_dir":""},
{"name":"le","cert":"","key":"","chain":"","fullchain":"","le_dir":"/etc/letsencrypt/live/x"},
{"name":"evil","cert":"/etc/cert.pem","key":"/etc/privkey.pem","chain":"/etc/../tmp/chain.pem","fullchain":"","le_dir":""}],
"backup_dir_local":"BACKUPDIR","config":"/etc/x.conf"}`

const checkJSON = `{"schema":1,"action":"run","mode":"check","exit_code":4,"status":"outdated","errors":[],"warnings":["w1"],
"results":[{"job":"d@f5a","deployment":"d","bigip":"f5a","result":"OUTDATED","exit_code":4,"message":"older certificate"}]}`

const discJSON = `{"schema":1,"action":"discover","exit_code":0,"status":"ok","errors":[],"warnings":[],
"bigips":[{"name":"f5a","host":"10.0.0.1","read":true,"version":"17.1.3.4","failover":"active","device":"f5a.test",
"device_groups":[{"name":"dg","type":"sync-failover","auto_sync":"disabled","status":"In Sync","members":["f5a","f5b"]}],
"client_ssl":[{"profile":"www","entry":"default","certificate":"c.crt","chain":"ch","key":"k","virtual_servers":[{"name":"vs1","destination":"1.2.3.4:443"}]}],
"server_ssl":[],"certificates":[{"name":"c.crt","sha256":"","expires":"2027-01-01","cn":"x"}],"unused_certificates":[]}]}`

const dryJSON = `{"schema":1,"action":"run","mode":"dry-run","exit_code":0,"status":"ok","errors":[],"warnings":[],
"results":[{"job":"d@f5a","deployment":"d","bigip":"f5a","result":"DRYRUN","exit_code":0,"message":"would deploy"}]}`
const dryBadJSON = `{"schema":1,"action":"run","mode":"dry-run","exit_code":1,"status":"failed","errors":["certificate expired"],"warnings":[],
"results":[{"job":"bad@f5a","deployment":"bad","bigip":"f5a","result":"FAILED","exit_code":1,"message":"certificate expired"}]}`
const deployJSON = `{"schema":1,"action":"run","mode":"deploy","exit_code":0,"status":"ok","errors":[],"warnings":[],
"results":[{"job":"d@f5a","deployment":"d","bigip":"f5a","result":"UPDATED","exit_code":0,"message":"deployed","backup_set":"20261217-093000"}]}`
const backupsJSON = `{"schema":1,"action":"list-backups","exit_code":0,"status":"ok","errors":[],"warnings":[],
"backups":[{"deployment":"d","bigip":"f5a","set":"20261217-093000","files":7,"where":"remote"},{"deployment":"d","bigip":"f5a","set":"20261217-093000","files":null,"where":"local"}]}`
const rollbackJSON = `{"schema":1,"action":"rollback","exit_code":0,"status":"ok","errors":[],"warnings":[],
"results":[{"job":"d@f5a","deployment":"d","bigip":"f5a","result":"RESTORED","exit_code":0,"message":"restored"}]}`
const renameJSON = `{"schema":1,"action":"rename-profile","exit_code":0,"status":"ok","errors":[],"warnings":[],"results":[]}`

type env struct {
	srv  *Server
	ts   *httptest.Server
	st   *users.Store
	data string
	dest string // the folder the configuration uses for certificate "c"
	log  string // every call the fake tool received
	conf string // the configuration file the tool is pointed at
}

// realSort is the project's own f5-cert-sort.sh, which the upload tests run for real.
func realSort(t *testing.T) string {
	p, err := filepath.Abs("../../../f5-cert-sort.sh")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); err != nil {
		t.Skip("f5-cert-sort.sh not found")
	}
	return p
}

const (
	pwM = "manager long password"
	pwU = "ordinary long password"
	pwV = "read only long password!"
	pwA = "second long passphrase here 4"
)

func setup(t *testing.T) *env {
	t.Helper()
	dir := t.TempDir()
	back := filepath.Join(dir, "backups")
	os.MkdirAll(filepath.Join(back, "_runs"), 0o700)
	os.WriteFile(filepath.Join(back, "_runs", "20261217T090000Z-1.json"),
		[]byte(`{"schema":1,"mode":"check","trigger":"cli","started":"2026-12-17T09:00:00Z","exit_code":0,"status":"ok","results":[{"deployment":"d","bigip":"f5a","result":"UPTODATE"}]}`), 0o600)
	tool := filepath.Join(dir, "tool.sh")
	destDir := filepath.Join(dir, "certs", "c")
	logf := filepath.Join(dir, "calls.log")
	heredoc := func(name, body string) string { return "cat <<'J_" + name + "'\n" + body + "\nJ_" + name + "\n" }
	script := "#!/bin/bash\necho \"$*\" >> " + logf + "\nargs=\" $* \"\ncase \"$args\" in\n" +
		"*\" --list \"*) " + heredoc("L", strings.ReplaceAll(strings.ReplaceAll(listJSON, "BACKUPDIR", back), "DESTDIR", destDir)) + ";;\n" +
		"*\" --validate \"*) f=$2; if grep -q BAD \"$f\"; then printf '{\"schema\":1,\"action\":\"validate\",\"exit_code\":2,\"status\":\"usage\",\"errors\":[\"%s:3: unknown setting bogus in [deploy:d]\"],\"warnings\":[]}' \"$f\"; exit 2; elif grep -q NOCERT \"$f\"; then printf '{\"schema\":1,\"action\":\"validate\",\"exit_code\":1,\"status\":\"failed\",\"errors\":[\"cert c: cannot read the private key: /srv/none\"],\"warnings\":[]}'; exit 1; else printf '{\"schema\":1,\"action\":\"validate\",\"exit_code\":0,\"status\":\"ok\",\"errors\":[],\"warnings\":[\"a warning\"]}'; fi;;\n" +
		"*\" --check \"*) sleep 0.3; " + heredoc("C", checkJSON) + "exit 4;;\n" +
		"*\" --discover \"*) " + heredoc("D", discJSON) + ";;\n" +
		"*\" --rollback \"*) " + heredoc("R", rollbackJSON) + ";;\n" +
		"*\" --list-backups \"*) " + heredoc("K", backupsJSON) + ";;\n" +
		"*\" --rename-profile \"*) " + heredoc("RN", renameJSON) + ";;\n" +
		"*\" --deploy bad --dry-run \"*) echo 'dry run text' >&2; " + heredoc("B", dryBadJSON) + "exit 1;;\n" +
		"*\" --deploy \"*\" --dry-run \"*) echo 'dry run text' >&2; sleep 0.3; " + heredoc("Y", dryJSON) + ";;\n" +
		"*\" --deploy \"*) echo 'deploying' >&2; sleep 0.6; " + heredoc("P", deployJSON) + ";;\nesac\n"
	os.WriteFile(tool, []byte(script), 0o700)
	sortTool := filepath.Join(dir, "sort.sh")
	os.WriteFile(sortTool, []byte("#!/bin/bash\necho \"$*\" >> "+logf+"\nexec "+realSort(t)+" \"$@\"\n"), 0o700)
	data := filepath.Join(dir, "data")
	os.MkdirAll(data, 0o700)
	confDir := filepath.Join(dir, "etc")
	os.MkdirAll(confDir, 0o700)
	confFile := filepath.Join(confDir, "f5-cert-push.conf")
	os.WriteFile(confFile, []byte(sampleConf), 0o600)
	st, err := users.Open(filepath.Join(data, "users.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range []struct {
		n string
		r users.Role
		p string
	}{{"mgr", users.Manager, pwM}, {"adm", users.Admin, pwA}, {"usr", users.User, pwU}, {"view", users.Viewer, pwV}} {
		if err := st.Add(a.n, a.r, a.p); err != nil {
			t.Fatal(err)
		}
	}
	s, err := New(st, &runner.Runner{Script: tool, Config: confFile, Timeout: 20 * time.Second, SortScript: sortTool}, data, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(func() { ts.Close(); s.Close() })
	return &env{s, ts, st, data, destDir, logf, confFile}
}

func client(t *testing.T) *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func body(r *http.Response) string { b, _ := io.ReadAll(r.Body); r.Body.Close(); return string(b) }

func (e *env) login(t *testing.T, c *http.Client, user, pw string) *http.Response {
	t.Helper()
	r, err := c.PostForm(e.ts.URL+"/login", url.Values{"user": {user}, "password": {pw}})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

var csrfRx = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

func (e *env) csrf(t *testing.T, c *http.Client) string {
	t.Helper()
	r, _ := c.Get(e.ts.URL + "/")
	m := csrfRx.FindStringSubmatch(body(r))
	if m == nil {
		t.Fatal("no csrf token on the dashboard")
	}
	return m[1]
}

func TestSignInRequired(t *testing.T) {
	e := setup(t)
	c := client(t)
	for _, p := range []string{"/", "/discover", "/jobs/abc"} {
		r, _ := c.Get(e.ts.URL + p)
		if r.StatusCode != 303 || r.Header.Get("Location") != "/login" {
			t.Errorf("%s without a session: %d %s", p, r.StatusCode, r.Header.Get("Location"))
		}
	}
	for _, p := range []string{"/check", "/discover", "/logout"} {
		r, _ := c.PostForm(e.ts.URL+p, url.Values{})
		if r.StatusCode != 303 {
			t.Errorf("POST %s without a session: %d", p, r.StatusCode)
		}
	}
	r, _ := c.Get(e.ts.URL + "/login")
	if r.StatusCode != 200 {
		t.Errorf("login page: %d", r.StatusCode)
	}
	h := r.Header
	if !strings.Contains(h.Get("Content-Security-Policy"), "default-src 'none'") || h.Get("X-Frame-Options") != "DENY" || h.Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("security headers: %v", h)
	}
	// a browser takes the Origin of a form post from this policy: with "no-referrer" it sends "null", and
	// every form of ours, the sign-in included, would be refused
	if p := h.Get("Referrer-Policy"); p != "same-origin" {
		t.Errorf("Referrer-Policy %q", p)
	}
	for o, want := range map[string]int{e.ts.URL: 401, "null": 403, "http://evil.example": 403} {
		req, _ := http.NewRequest("POST", e.ts.URL+"/login", strings.NewReader("user=nobody&password=x"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", o)
		if r, err := c.Do(req); err != nil || r.StatusCode != want {
			t.Errorf("sign-in with Origin %s: %v %v, want %d", o, r, err, want)
		}
	}
}

func TestLoginAndDashboard(t *testing.T) {
	e := setup(t)
	c := client(t)
	bad := e.login(t, c, "mgr", "wrong password here")
	if bad.StatusCode != 401 || !strings.Contains(body(bad), "Invalid user name or password") {
		t.Error("a wrong password must give the generic message")
	}
	unk := e.login(t, c, "nobody", "wrong password here")
	if unk.StatusCode != 401 {
		t.Error("an unknown user must look the same")
	}
	ok := e.login(t, c, "mgr", pwM)
	if ok.StatusCode != 303 {
		t.Fatalf("login: %d", ok.StatusCode)
	}
	var ck *http.Cookie
	for _, k := range ok.Cookies() {
		if k.Name == cookieName {
			ck = k
		}
	}
	if ck == nil || !ck.HttpOnly || ck.SameSite != http.SameSiteStrictMode || len(ck.Value) < 40 {
		t.Errorf("cookie: %+v", ck)
	}
	r, _ := c.Get(e.ts.URL + "/")
	b := body(r)
	if r.StatusCode != 200 || !strings.Contains(b, "mgr") || !strings.Contains(b, "UPTODATE") {
		t.Errorf("dashboard: %d", r.StatusCode)
	}
	// text from the tool is escaped
	if strings.Contains(b, "<script>alert(1)</script>") || !strings.Contains(b, "&lt;script&gt;") {
		t.Error("a name from the tool was not escaped")
	}
}

func TestLockoutThroughTheWeb(t *testing.T) {
	e := setup(t)
	c := client(t)
	for i := 0; i < users.MaxFailures; i++ {
		e.login(t, c, "usr", "wrong password here")
	}
	r := e.login(t, c, "usr", pwU)
	if r.StatusCode != 401 {
		t.Errorf("the right password must be refused while locked: %d", r.StatusCode)
	}
	if !strings.Contains(readFile(t, filepath.Join(e.data, "audit.log")), "account locked until") {
		t.Error("the audit log lacks the lock")
	}
}

func readFile(t *testing.T, p string) string { b, _ := os.ReadFile(p); return string(b) }

func TestCSRFAndOrigin(t *testing.T) {
	e := setup(t)
	c := client(t)
	e.login(t, c, "usr", pwU)
	tok := e.csrf(t, c)
	r, _ := c.PostForm(e.ts.URL+"/check", url.Values{})
	if r.StatusCode != 403 {
		t.Errorf("a POST without the token: %d", r.StatusCode)
	}
	r, _ = c.PostForm(e.ts.URL+"/check", url.Values{"csrf": {"wrong"}})
	if r.StatusCode != 403 {
		t.Errorf("a POST with a wrong token: %d", r.StatusCode)
	}
	req, _ := http.NewRequest("POST", e.ts.URL+"/check", strings.NewReader(url.Values{"csrf": {tok}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "http://evil.example")
	r, _ = c.Do(req)
	if r.StatusCode != 403 {
		t.Errorf("a cross-origin POST: %d", r.StatusCode)
	}
	req, _ = http.NewRequest("POST", e.ts.URL+"/check", strings.NewReader(url.Values{"csrf": {tok}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", e.ts.URL)
	r, _ = c.Do(req)
	if r.StatusCode != 303 {
		t.Errorf("a proper POST: %d", r.StatusCode)
	}
	// DNS rebinding: a foreign Host header
	req, _ = http.NewRequest("GET", e.ts.URL+"/login", nil)
	req.Host = "attacker.example"
	r, _ = c.Do(req)
	if r.StatusCode != 421 {
		t.Errorf("a foreign Host header: %d", r.StatusCode)
	}
}

func TestViewerIsReadOnly(t *testing.T) {
	e := setup(t)
	c := client(t)
	e.login(t, c, "view", pwV)
	tok := e.csrf(t, c)
	for _, p := range []string{"/check", "/discover"} {
		r, _ := c.PostForm(e.ts.URL+p, url.Values{"csrf": {tok}, "bigip": {"f5a"}})
		if r.StatusCode != 403 {
			t.Errorf("viewer POST %s: %d", p, r.StatusCode)
		}
	}
	r, _ := c.Get(e.ts.URL + "/")
	if strings.Contains(body(r), `action="/check"`) {
		t.Error("a viewer is shown the check button")
	}
	if !strings.Contains(readFile(t, filepath.Join(e.data, "audit.log")), `"event":"denied"`) {
		t.Error("the refusal is not in the audit log")
	}
}

func TestCheckJobAndDiscover(t *testing.T) {
	e := setup(t)
	c := client(t)
	e.login(t, c, "usr", pwU)
	tok := e.csrf(t, c)
	r, _ := c.PostForm(e.ts.URL+"/check", url.Values{"csrf": {tok}})
	loc := r.Header.Get("Location")
	if r.StatusCode != 303 || !strings.HasPrefix(loc, "/jobs/") {
		t.Fatalf("start: %d %s", r.StatusCode, loc)
	}
	r, _ = c.Get(e.ts.URL + loc)
	if !strings.Contains(body(r), `http-equiv="refresh"`) {
		t.Error("a running job must refresh itself")
	}
	// a second slow action is refused while the first runs
	r, _ = c.PostForm(e.ts.URL+"/discover", url.Values{"csrf": {tok}, "bigip": {"f5a"}})
	if r.StatusCode != 409 {
		t.Errorf("second slow action: %d", r.StatusCode)
	}
	var b string
	for i := 0; i < 50; i++ {
		time.Sleep(100 * time.Millisecond)
		r, _ = c.Get(e.ts.URL + loc)
		b = body(r)
		if !strings.Contains(b, `http-equiv="refresh"`) {
			break
		}
	}
	if !strings.Contains(b, "OUTDATED") || !strings.Contains(b, "older certificate") || !strings.Contains(b, "w1") {
		t.Errorf("check result: %s", b)
	}
	// the finished check is on the dashboard and survives a restart (file)
	r, _ = c.Get(e.ts.URL + "/")
	if !strings.Contains(body(r), "OUTDATED") {
		t.Error("the dashboard lacks the last check")
	}
	// discovery
	r, _ = c.PostForm(e.ts.URL+"/discover", url.Values{"csrf": {tok}, "bigip": {"f5a"}})
	loc = r.Header.Get("Location")
	for i := 0; i < 50; i++ {
		time.Sleep(100 * time.Millisecond)
		r, _ = c.Get(e.ts.URL + loc)
		b = body(r)
		if !strings.Contains(b, `http-equiv="refresh"`) {
			break
		}
	}
	for _, want := range []string{"17.1.3.4", "vs1", "1.2.3.4:443", "In Sync", "c.crt"} {
		if !strings.Contains(b, want) {
			t.Errorf("discover page lacks %q", want)
		}
	}
	// a bad BIG-IP name is refused before anything runs
	for _, bad := range []string{"", "a b", "--all", "a;b"} {
		r, _ = c.PostForm(e.ts.URL+"/discover", url.Values{"csrf": {tok}, "bigip": {bad}})
		if r.StatusCode != 400 {
			t.Errorf("bigip %q: %d", bad, r.StatusCode)
		}
	}
}

func TestLogoutAndRemovedUser(t *testing.T) {
	e := setup(t)
	c := client(t)
	e.login(t, c, "usr", pwU)
	tok := e.csrf(t, c)
	c2 := client(t)
	e.login(t, c2, "usr", pwU)
	e.st.Remove("usr") // a removed account loses its sessions at the next request
	r, _ := c2.Get(e.ts.URL + "/")
	if r.StatusCode != 303 {
		t.Errorf("removed user still signed in: %d", r.StatusCode)
	}
	r, _ = c.PostForm(e.ts.URL+"/logout", url.Values{"csrf": {tok}})
	if r.StatusCode != 303 {
		t.Errorf("logout: %d", r.StatusCode)
	}
}

func TestPasswordChangeEndsSessions(t *testing.T) {
	e := setup(t)
	c := client(t)
	e.login(t, c, "usr", pwU)
	if r, _ := c.Get(e.ts.URL + "/"); r.StatusCode != 200 {
		t.Fatalf("before: %d", r.StatusCode)
	}
	if err := e.st.SetPassword("usr", "a brand new long password"); err != nil {
		t.Fatal(err)
	}
	if r, _ := c.Get(e.ts.URL + "/"); r.StatusCode != 303 {
		t.Errorf("an old session survived a password change: %d", r.StatusCode)
	}
	// signing in again with the new password works
	if r := e.login(t, c, "usr", "a brand new long password"); r.StatusCode != 303 {
		t.Errorf("new password: %d", r.StatusCode)
	}
	if r, _ := c.Get(e.ts.URL + "/"); r.StatusCode != 200 {
		t.Errorf("after signing in again: %d", r.StatusCode)
	}
}

func TestSessionTimeouts(t *testing.T) {
	ss := newSessionStore()
	now := time.Now()
	tok, _ := ss.create("u", users.User, "a", "tag", now)
	if ss.get(tok, now.Add(idleTimeout-time.Minute)) == nil {
		t.Error("an active session ended early")
	}
	if ss.get(tok, now.Add(idleTimeout-time.Minute).Add(idleTimeout+time.Second)) != nil {
		t.Error("an idle session did not expire")
	}
	tok, _ = ss.create("u", users.User, "a", "tag", now)
	for i := 1; i <= 25; i++ { // kept alive, but not beyond the absolute limit
		ss.get(tok, now.Add(time.Duration(i)*29*time.Minute))
	}
	if ss.get(tok, now.Add(absoluteTimeout+time.Minute)) != nil {
		t.Error("the absolute limit did not end the session")
	}
}

func TestAddressLimiter(t *testing.T) {
	l := newLimiter()
	now := time.Now()
	for i := 0; i < limitMax; i++ {
		if !l.allow("1.2.3.4", now) {
			t.Fatalf("attempt %d refused too early", i)
		}
	}
	if l.allow("1.2.3.4", now) || !l.allow("5.6.7.8", now) {
		t.Error("limiter")
	}
	if !l.allow("1.2.3.4", now.Add(limitWindow+time.Second)) {
		t.Error("the block did not end")
	}
	l.forgive("5.6.7.8")
	if len(l.fails["5.6.7.8"]) != 0 {
		t.Error("forgive did not take the attempt back")
	}
}

func TestParallelGuessesCannotBeatTheLock(t *testing.T) {
	e := setup(t)
	// 40 guesses at once, one of them right: whatever order they run in, the account must end up locked
	// and the right one must not get in after the lock took effect
	type res struct{ code int }
	ch := make(chan res, 40)
	for i := 0; i < 40; i++ {
		go func(i int) {
			c := client(t)
			pw := "wrong guess number " + string(rune('a'+i%26))
			if i == 39 {
				pw = pwU
			}
			r, err := c.PostForm(e.ts.URL+"/login", url.Values{"user": {"usr"}, "password": {pw}})
			if err != nil {
				ch <- res{0}
				return
			}
			r.Body.Close()
			ch <- res{r.StatusCode}
		}(i)
	}
	okLogins := 0
	for i := 0; i < 40; i++ {
		if (<-ch).code == 303 {
			okLogins++
		}
	}
	a, _ := e.st.Get("usr")
	if !a.LockedUntil.After(time.Now()) && a.Failed < users.MaxFailures {
		t.Errorf("the account is not locked after 39 wrong guesses: %+v", a)
	}
	// at most MaxFailures guesses were ever verified, so the right password got in only if it was among them
	if okLogins > 1 {
		t.Errorf("%d sign-ins", okLogins)
	}
}

const sampleConf = `# my configuration
# keep this comment

[defaults]
keep = 4
sync  =  auto

# the lab unit
[f5:f5a]
host = 10.0.0.1

[cert:c]
cert = /srv/c/cert.pem
key = /srv/c/privkey.pem

[deploy:d]
f5 = f5a
cert = c
profile = www
`
