//go:build !windows

package web

import (
	"context"
	"fmt"
	"html"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lothortech/f5-cert-push/gui/internal/sshkey"
	"github.com/lothortech/f5-cert-push/gui/internal/sshtest"
)

// sshEnv points the configuration at a fake BIG-IP that really speaks SSH.
func sshEnv(t *testing.T, password string) (*env, *sshtest.Server, string) {
	e := setup(t)
	s := sshtest.Start(t, password)
	kh := filepath.Join(t.TempDir(), "ssh", "known_hosts")
	text := strings.Replace(e.readConf(t), "[defaults]\n", "[defaults]\nknown_hosts_file = "+kh+"\n", 1) +
		fmt.Sprintf("\n[f5:lab]\nhost = %s\nport = %d\n", s.Host, s.Port)
	if err := os.WriteFile(e.conf, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return e, s, kh
}

func TestSSHPagesAreForManagersAndAdmins(t *testing.T) {
	e, _, _ := sshEnv(t, "pw")
	for _, who := range []struct{ n, pw string }{{"usr", pwU}, {"view", pwV}} {
		c, tok := user(t, e, who.n, who.pw)
		for _, p := range []string{"/ssh", "/ssh/key?name=x"} {
			if r := mustGet(t, c, e.ts.URL+p); r.StatusCode != 403 {
				t.Errorf("%s GET %s: %d", who.n, p, r.StatusCode)
			}
		}
		for _, p := range []string{"/ssh/key", "/ssh/use", "/ssh/hostkey", "/ssh/pin", "/ssh/test"} {
			if r := e.post(t, c, p, url.Values{"csrf": {tok}}); r.StatusCode != 403 {
				t.Errorf("%s POST %s: %d", who.n, p, r.StatusCode)
			}
		}
		if strings.Contains(body(mustGet(t, c, e.ts.URL+"/")), `href="/ssh"`) {
			t.Errorf("%s is shown the SSH link", who.n)
		}
	}
	a, _ := user(t, e, "adm", pwA)
	if r := mustGet(t, a, e.ts.URL+"/ssh"); r.StatusCode != 200 {
		t.Errorf("admin: %d", r.StatusCode)
	}
}

func TestMakingKeys(t *testing.T) {
	e, _, _ := sshEnv(t, "pw")
	c, tok := user(t, e, "mgr", pwM)
	r := e.post(t, c, "/ssh/key", url.Values{"csrf": {tok}, "name": {"main"}, "type": {"ed25519"}})
	if r.StatusCode != 303 || r.Header.Get("Location") != "/ssh/key?name=main" {
		t.Fatalf("make: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	priv := filepath.Join(e.data, "keys", "main")
	if fi, err := os.Stat(priv); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("private key: %v %v", err, fi)
	}
	secret, _ := os.ReadFile(priv)
	page := body(mustGet(t, c, e.ts.URL+"/ssh/key?name=main"))
	if !strings.Contains(page, "ssh-ed25519 ") || !strings.Contains(page, "authorized_keys") || strings.Contains(page, "PRIVATE") ||
		strings.Contains(page, string(secret[40:80])) || !strings.Contains(page, "authorize-key --data "+e.data+" --config "+e.conf+" --f5 ") || !strings.Contains(page, `data-copy="cmd"`) {
		t.Errorf("key page: %s", page)
	}
	if list := body(mustGet(t, c, e.ts.URL+"/ssh")); !strings.Contains(list, "SHA256:") || strings.Contains(list, "PRIVATE") {
		t.Errorf("list: %s", list)
	}
	for _, v := range []url.Values{{"name": {"main"}, "type": {"ed25519"}}, {"name": {"../x"}, "type": {"ed25519"}}, {"name": {"y"}, "type": {"rsa"}}, {"name": {""}, "type": {"ecdsa"}}} {
		v.Set("csrf", tok)
		if r := e.post(t, c, "/ssh/key", v); r.StatusCode != 400 {
			t.Errorf("%v: %d", v, r.StatusCode)
		}
	}
	if again, _ := os.ReadFile(priv); string(again) != string(secret) {
		t.Error("an existing key was changed")
	}
	if r := mustGet(t, c, e.ts.URL+"/ssh/key?name=nosuch"); r.StatusCode != 404 {
		t.Errorf("no such key: %d", r.StatusCode)
	}
	if al := readFile(t, filepath.Join(e.data, "audit.log")); !strings.Contains(al, "ssh.key.created") || strings.Contains(al, "PRIVATE") {
		t.Errorf("audit: %s", al)
	}
}

func TestUseKeyGoesThroughTheConfigurationReview(t *testing.T) {
	e, _, _ := sshEnv(t, "pw")
	c, tok := user(t, e, "mgr", pwM)
	e.post(t, c, "/ssh/key", url.Values{"csrf": {tok}, "name": {"main"}, "type": {"ed25519"}})
	before := e.readConf(t)
	r := e.post(t, c, "/ssh/use", url.Values{"csrf": {tok}, "f5": {"lab"}, "key": {"main"}})
	b := body(r)
	want := "ssh_key = " + filepath.Join(e.data, "keys", "main")
	if r.StatusCode != 200 || !strings.Contains(strings.ReplaceAll(b, "&#43;", "+"), "+ "+want) || !strings.Contains(b, `action="/confirm"`) {
		t.Fatalf("review: %d %s", r.StatusCode, b)
	}
	if e.readConf(t) != before {
		t.Fatal("changed before the confirm")
	}
	body(e.post(t, c, "/confirm", url.Values{"csrf": {tok}, "plan": {planRx.FindStringSubmatch(b)[1]}}))
	if !strings.Contains(e.readConf(t), want) {
		t.Error("not saved")
	}
	for _, v := range []url.Values{{"f5": {"nosuch"}, "key": {"main"}}, {"f5": {"lab"}, "key": {"nokey"}}, {"f5": {"lab"}, "key": {"../main"}}} {
		v.Set("csrf", tok)
		if r := e.post(t, c, "/ssh/use", v); r.StatusCode != 400 {
			t.Errorf("%v: %d", v, r.StatusCode)
		}
	}
}

func TestHostKeyIsPinnedOnlyAgainstTheConsoleFingerprint(t *testing.T) {
	e, s, kh := sshEnv(t, "pw")
	c, tok := user(t, e, "mgr", pwM)
	fp := sshkey.Fingerprint(s.HostKey)
	page := html.UnescapeString(body(e.post(t, c, "/ssh/hostkey", url.Values{"csrf": {tok}, "f5": {"lab"}})))
	if !strings.Contains(page, fp) || !strings.Contains(page, "ssh-keygen -lf") || !strings.Contains(page, "Check and pin") {
		t.Fatalf("host key page: %s", page)
	}
	if _, err := os.Stat(kh); err == nil {
		t.Fatal("pinned just by looking")
	}
	for _, answer := range []string{"", "SHA256:wrongwrongwrong", "256 SHA256:" + strings.Repeat("A", 43) + " root@x (ED25519)"} {
		r := e.post(t, c, "/ssh/pin", url.Values{"csrf": {tok}, "f5": {"lab"}, "fingerprint": {answer}})
		if r.StatusCode != 422 || !strings.Contains(body(r), "does not contain this fingerprint") {
			t.Errorf("answer %q: %d", answer, r.StatusCode)
		}
	}
	if _, err := os.Stat(kh); err == nil {
		t.Fatal("pinned on a wrong fingerprint")
	}
	line := "256 " + fp + " root@bigip (ED25519)\n256 SHA256:other (ECDSA)"
	r := e.post(t, c, "/ssh/pin", url.Values{"csrf": {tok}, "f5": {"lab"}, "fingerprint": {line}})
	if b := body(r); r.StatusCode != 200 || !strings.Contains(b, "Pinned now") {
		t.Fatalf("pin: %d %s", r.StatusCode, b)
	}
	if b, _ := os.ReadFile(kh); strings.Count(string(b), "\n") != 1 || !strings.Contains(string(b), fmt.Sprintf("[%s]:%d", s.Host, s.Port)) {
		t.Errorf("known_hosts: %q", b)
	}
	if fi, _ := os.Stat(kh); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode().Perm())
	}
	if b := body(e.post(t, c, "/ssh/hostkey", url.Values{"csrf": {tok}, "f5": {"lab"}})); !strings.Contains(b, "already pinned") {
		t.Errorf("second look: %s", b)
	}
	// a BIG-IP whose key is different from the pinned one: the page refuses to replace it
	other := sshtest.Start(t, "pw")
	os.Remove(kh)
	sshkey.Pin(kh, s.Host, s.Port, other.HostKey)
	r = e.post(t, c, "/ssh/pin", url.Values{"csrf": {tok}, "f5": {"lab"}, "fingerprint": {fp}})
	if b := body(r); r.StatusCode != 422 || !strings.Contains(b, "different host key is pinned") {
		t.Errorf("changed key: %d %s", r.StatusCode, b)
	}
	if r := e.post(t, c, "/ssh/hostkey", url.Values{"csrf": {tok}, "f5": {"nosuch"}}); r.StatusCode != 400 {
		t.Errorf("unknown BIG-IP: %d", r.StatusCode)
	}
}

func TestLoginTest(t *testing.T) {
	e, s, kh := sshEnv(t, "pw")
	c, tok := user(t, e, "mgr", pwM)
	ctx := context.Background()
	// no key chosen yet
	if b := body(e.post(t, c, "/ssh/test", url.Values{"csrf": {tok}, "f5": {"lab"}})); !strings.Contains(b, "no ssh_key") {
		t.Errorf("no key: %s", b)
	}
	e.post(t, c, "/ssh/key", url.Values{"csrf": {tok}, "name": {"main"}, "type": {"ed25519"}})
	rb := body(e.post(t, c, "/ssh/use", url.Values{"csrf": {tok}, "f5": {"lab"}, "key": {"main"}}))
	body(e.post(t, c, "/confirm", url.Values{"csrf": {tok}, "plan": {planRx.FindStringSubmatch(rb)[1]}}))

	b := body(e.post(t, c, "/ssh/test", url.Values{"csrf": {tok}, "f5": {"lab"}}))
	if !strings.Contains(b, "host key is not pinned") || strings.Contains(b, "login works") {
		t.Errorf("before pinning: %s", b)
	}
	key, _ := sshkey.ScanHostKey(ctx, s.Host, s.Port, "", 5*time.Second)
	sshkey.Pin(kh, s.Host, s.Port, key)
	b = body(e.post(t, c, "/ssh/test", url.Values{"csrf": {tok}, "f5": {"lab"}}))
	if !strings.Contains(b, "does not accept this key") {
		t.Errorf("before authorizing: %s", b)
	}
	k, _ := sshkey.Load(filepath.Join(e.data, "keys"), "main")
	tg := sshkey.Target{Host: s.Host, Port: s.Port, KnownHosts: kh}
	if got, err := sshkey.Authorize(ctx, tg, sshkey.Auth{Password: "pw"}, k.Line); err != nil || got != "added" {
		t.Fatal(got, err)
	}
	b = body(e.post(t, c, "/ssh/test", url.Values{"csrf": {tok}, "f5": {"lab"}}))
	if !strings.Contains(b, "The key login works: BIG-IP 17.1.3.4") || !strings.Contains(b, "Discover") || strings.Contains(b, "To fix") {
		t.Errorf("after authorizing: %s", b)
	}
	s.Allow = "{ 10.8.8.8 }"
	if b = body(e.post(t, c, "/ssh/test", url.Values{"csrf": {tok}, "f5": {"lab"}})); !strings.Contains(b, "To fix") || !strings.Contains(b, "allow list") {
		t.Errorf("allow list: %s", b)
	}
	if al := readFile(t, filepath.Join(e.data, "audit.log")); !strings.Contains(al, "ssh.test") {
		t.Errorf("audit: %s", al)
	}
}

func TestCSPAllowsOnlyOurOwnScript(t *testing.T) {
	e, _, _ := sshEnv(t, "pw")
	c, _ := user(t, e, "mgr", pwM)
	r := mustGet(t, c, e.ts.URL+"/ssh")
	csp := r.Header.Get("Content-Security-Policy")
	if !strings.Contains(csp, "script-src 'self'") || strings.Contains(csp, "unsafe") {
		t.Errorf("CSP: %s", csp)
	}
	if page := body(r); strings.Contains(page, "onclick") || strings.Contains(page, "<script>") {
		t.Error("an inline script or handler in a page")
	}
	if r := mustGet(t, c, e.ts.URL+"/static/app.js"); r.StatusCode != 200 {
		t.Errorf("app.js: %d", r.StatusCode)
	}
}

func TestKnownHostsFileCannotPointAtOurOwnData(t *testing.T) {
	e, _, _ := sshEnv(t, "pw")
	c, tok := user(t, e, "mgr", pwM)
	users := filepath.Join(e.data, "users.json")
	before, _ := os.ReadFile(users)
	text := strings.Replace(e.readConf(t), "known_hosts_file = ", "known_hosts_file = "+users+"\n#was ", 1)
	os.WriteFile(e.conf, []byte(text), 0o600)
	r := e.post(t, c, "/ssh/hostkey", url.Values{"csrf": {tok}, "f5": {"lab"}})
	if b := body(r); r.StatusCode == 200 || !strings.Contains(b, "data folder") {
		t.Errorf("hostkey: %d %s", r.StatusCode, b)
	}
	r = e.post(t, c, "/ssh/pin", url.Values{"csrf": {tok}, "f5": {"lab"}, "fingerprint": {"x"}})
	if r.StatusCode == 200 {
		t.Errorf("pin: %d", r.StatusCode)
	}
	if after, _ := os.ReadFile(users); string(after) != string(before) {
		t.Error("the accounts file was written to")
	}
	// a link is refused too
	link := filepath.Join(t.TempDir(), "kh")
	os.Symlink(users, link)
	text = strings.Replace(e.readConf(t), "known_hosts_file = "+users, "known_hosts_file = "+link, 1)
	os.WriteFile(e.conf, []byte(text), 0o600)
	if r := e.post(t, c, "/ssh/pin", url.Values{"csrf": {tok}, "f5": {"lab"}, "fingerprint": {"x"}}); r.StatusCode == 200 {
		t.Errorf("link: %d", r.StatusCode)
	}
	if after, _ := os.ReadFile(users); string(after) != string(before) {
		t.Error("the accounts file was written through a link")
	}
}

func TestKnownHostsFolderLinkIntoDataIsRefused(t *testing.T) {
	e, _, _ := sshEnv(t, "pw")
	c, tok := user(t, e, "mgr", pwM)
	linkDir := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.Symlink(e.data, linkDir); err != nil {
		t.Skip("no symlinks here")
	}
	before, _ := os.ReadFile(filepath.Join(e.data, "users.json"))
	text := strings.Replace(e.readConf(t), "known_hosts_file = ", "known_hosts_file = "+filepath.Join(linkDir, "users.json")+"\n#was ", 1)
	os.WriteFile(e.conf, []byte(text), 0o600)
	r := e.post(t, c, "/ssh/pin", url.Values{"csrf": {tok}, "f5": {"lab"}, "fingerprint": {"x"}})
	if r.StatusCode == 200 {
		t.Errorf("pin through a folder link: %d", r.StatusCode)
	}
	if after, _ := os.ReadFile(filepath.Join(e.data, "users.json")); string(after) != string(before) {
		t.Error("the accounts file was written through a folder link")
	}
}

func TestKnownHostsNewFolderBehindALinkIntoDataIsRefused(t *testing.T) {
	e, _, _ := sshEnv(t, "pw")
	c, tok := user(t, e, "mgr", pwM)
	linkDir := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.Symlink(e.data, linkDir); err != nil {
		t.Skip("no symlinks here")
	}
	// the folder does not exist yet, but its parent is a link into the data folder
	target := filepath.Join(linkDir, "newdir", "known_hosts")
	text := strings.Replace(e.readConf(t), "known_hosts_file = ", "known_hosts_file = "+target+"\n#was ", 1)
	os.WriteFile(e.conf, []byte(text), 0o600)
	r := e.post(t, c, "/ssh/pin", url.Values{"csrf": {tok}, "f5": {"lab"}, "fingerprint": {"x"}})
	if r.StatusCode == 200 {
		t.Errorf("pin: %d", r.StatusCode)
	}
	if _, err := os.Stat(filepath.Join(e.data, "newdir")); err == nil {
		t.Error("a folder was made inside the data folder")
	}
}
