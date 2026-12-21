//go:build !windows

package web

import (
	"context"
	"encoding/json"
	"html"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

var sumRx = regexp.MustCompile(`name="sum" value="([0-9a-f]{64})"`)
var setRx = regexp.MustCompile(`name="set\.([0-9]+)\.keep" value="4"`)

func (e *env) readConf(t *testing.T) string {
	b, err := os.ReadFile(e.conf)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func (e *env) readBak(n string) string {
	b, _ := os.ReadFile(e.conf + ".bak." + n)
	return string(b)
}

func (e *env) formEdit(t *testing.T, who, pw, newKeep string) (string, int, string) {
	t.Helper()
	c, tok := user(t, e, who, pw)
	page := body(mustGet(t, c, e.ts.URL+"/config"))
	sum := sumRx.FindStringSubmatch(page)
	m := regexp.MustCompile(`name="set\.([0-9]+)\.keep" value="[0-9]+"`).FindStringSubmatch(page)
	if sum == nil || m == nil {
		t.Fatalf("form page: %s", page)
	}
	r := e.post(t, c, "/config/propose", url.Values{"csrf": {tok}, "sum": {sum[1]}, "set." + m[1] + ".keep": {newKeep}})
	b := body(r)
	return b, r.StatusCode, tok
}

func TestConfigViewAndRoles(t *testing.T) {
	e := setup(t)
	c, _ := user(t, e, "usr", pwU)
	page := body(mustGet(t, c, e.ts.URL+"/config"))
	if !strings.Contains(page, "[deploy:d]") || strings.Contains(page, `name="set.`) || !strings.Contains(page, "Only the manager and admins") {
		t.Errorf("read-only view: %s", page)
	}
	if r := mustGet(t, c, e.ts.URL+"/config/raw"); r.StatusCode != 403 {
		t.Errorf("a user on /config/raw: %d", r.StatusCode)
	}
	if r := e.post(t, c, "/config/propose", url.Values{}); r.StatusCode != 403 {
		t.Errorf("a user proposing: %d", r.StatusCode)
	}
	v, vtok := user(t, e, "view", pwV)
	for _, p := range []string{"/config", "/config/raw", "/config/backups"} {
		if r := mustGet(t, v, e.ts.URL+p); r.StatusCode != 403 {
			t.Errorf("viewer GET %s: %d", p, r.StatusCode)
		}
	}
	for _, p := range []string{"/config/propose", "/config/restore", "/config/draft"} {
		if r := e.post(t, v, p, url.Values{"csrf": {vtok}}); r.StatusCode != 403 {
			t.Errorf("viewer POST %s: %d", p, r.StatusCode)
		}
	}
	a, _ := user(t, e, "adm", pwA)
	if page := body(mustGet(t, a, e.ts.URL+"/config")); !strings.Contains(page, `name="set.`) {
		t.Error("an admin does not get the form")
	}
	if page := body(mustGet(t, a, e.ts.URL+"/config")); strings.Contains(page, "bad") && strings.Contains(page, "cannot") {
		t.Errorf("config page error: %s", page)
	}
}

func TestSaveFlow(t *testing.T) {
	e := setup(t)
	orig := e.readConf(t)
	c, tok := user(t, e, "mgr", pwM)
	propose := func(newKeep string) string {
		page := body(mustGet(t, c, e.ts.URL+"/config"))
		sum := sumRx.FindStringSubmatch(page)[1]
		m := regexp.MustCompile(`name="set\.([0-9]+)\.keep" value="[0-9]+"`).FindStringSubmatch(page)
		r := e.post(t, c, "/config/propose", url.Values{"csrf": {tok}, "sum": {sum}, "set." + m[1] + ".keep": {newKeep}})
		b := body(r)
		if r.StatusCode != 200 {
			t.Fatalf("propose %s: %d %s", newKeep, r.StatusCode, b)
		}
		return b
	}
	b := html.UnescapeString(propose("6"))
	for _, want := range []string{"- keep = 4", "+ keep = 6", "a warning", "Save the configuration"} {
		if !strings.Contains(b, want) {
			t.Errorf("review lacks %q:\n%s", want, b)
		}
	}
	if e.readConf(t) != orig {
		t.Fatal("changed before the confirm")
	}
	plan := planRx.FindStringSubmatch(b)[1]
	c2, tok2 := user(t, e, "usr", pwU)
	if r := e.post(t, c2, "/confirm", url.Values{"csrf": {tok2}, "plan": {plan}}); r.StatusCode != 409 {
		t.Errorf("another user's confirm: %d", r.StatusCode)
	}
	if r := e.post(t, c, "/confirm", url.Values{"csrf": {tok}, "plan": {"nonsense"}}); r.StatusCode != 409 {
		t.Errorf("a made-up plan: %d", r.StatusCode)
	}
	r := e.post(t, c, "/confirm", url.Values{"csrf": {tok}, "plan": {plan}})
	if page := body(r); r.StatusCode != 200 || !strings.Contains(page, "Configuration saved") || !strings.Contains(page, ".bak.1") {
		t.Fatalf("save: %d %s", r.StatusCode, page)
	}
	want := strings.Replace(orig, "keep = 4", "keep = 6", 1)
	if e.readConf(t) != want {
		t.Errorf("the file is not the original with only that line changed:\n%s", e.readConf(t))
	}
	if e.readBak("1") != orig {
		t.Error(".bak.1 is not the version before the save")
	}
	if fi, _ := os.Stat(e.conf); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode().Perm())
	}
	if fi, _ := os.Stat(e.conf + ".bak.1"); fi.Mode().Perm() != 0o600 {
		t.Errorf("backup mode %v", fi.Mode().Perm())
	}
	// a plan works once
	if r := e.post(t, c, "/confirm", url.Values{"csrf": {tok}, "plan": {plan}}); r.StatusCode != 409 {
		t.Errorf("second confirm: %d", r.StatusCode)
	}

	// the same person again within 10 minutes: the same editing session, no new backup
	b = propose("7")
	e.post(t, c, "/confirm", url.Values{"csrf": {tok}, "plan": {planRx.FindStringSubmatch(b)[1]}})
	if !strings.Contains(e.readConf(t), "keep = 7") || e.readBak("1") != orig || e.readBak("2") != "" {
		t.Errorf("same session: conf %v bak1 same-as-orig %v bak2 %q", strings.Contains(e.readConf(t), "keep = 7"), e.readBak("1") == orig, e.readBak("2"))
	}

	// the session has ended: the next save rotates, and bak.2 holds the original
	old, _ := json.Marshal(confState{User: "mgr", At: time.Now().Add(-11 * time.Minute)})
	os.WriteFile(filepath.Join(e.data, "confedit.json"), old, 0o600)
	before := e.readConf(t)
	b = propose("8")
	body(e.post(t, c, "/confirm", url.Values{"csrf": {tok}, "plan": {planRx.FindStringSubmatch(b)[1]}}))
	if e.readBak("1") != before || e.readBak("2") != orig {
		t.Errorf("after the session: bak1 is the previous (%v), bak2 is the original (%v)", e.readBak("1") == before, e.readBak("2") == orig)
	}

	// a different person within 10 minutes of that save is a different session
	before = e.readConf(t)
	ca, toka := user(t, e, "adm", pwA)
	page := body(mustGet(t, ca, e.ts.URL+"/config"))
	sum := sumRx.FindStringSubmatch(page)[1]
	m := regexp.MustCompile(`name="set\.([0-9]+)\.keep" value="[0-9]+"`).FindStringSubmatch(page)
	rb := body(e.post(t, ca, "/config/propose", url.Values{"csrf": {toka}, "sum": {sum}, "set." + m[1] + ".keep": {"9"}}))
	body(e.post(t, ca, "/confirm", url.Values{"csrf": {toka}, "plan": {planRx.FindStringSubmatch(rb)[1]}}))
	if e.readBak("1") != before {
		t.Error("another person's save did not rotate the backups")
	}
	al := readFile(t, filepath.Join(e.data, "audit.log"))
	if !strings.Contains(al, "config.saved") || strings.Contains(al, "keep = 9") {
		t.Errorf("audit log: %s", al)
	}
}

func TestNoChangeMakesNothing(t *testing.T) {
	e := setup(t)
	b, st, _ := e.formEdit(t, "mgr", pwM, "4")
	if st != 200 || !strings.Contains(b, "no change") {
		t.Fatalf("no-change page: %d %s", st, b)
	}
	if e.readBak("1") != "" || strings.Contains(b, `action="/confirm"`) {
		t.Error("a no-change save offered a confirm or made a backup")
	}
}

func TestRefusedFileIsNotSaved(t *testing.T) {
	e := setup(t)
	orig := e.readConf(t)
	c, tok := user(t, e, "mgr", pwM)
	sum := sumRx.FindStringSubmatch(body(mustGet(t, c, e.ts.URL+"/config")))[1]
	text := strings.Replace(orig, "profile = www", "profile = www\nBAD = 1", 1)
	r := e.post(t, c, "/config/propose", url.Values{"csrf": {tok}, "sum": {sum}, "mode": {"raw"}, "text": {strings.ReplaceAll(text, "\n", "\r\n")}})
	b := body(r)
	if r.StatusCode != 422 || !strings.Contains(b, "unknown setting bogus") || strings.Contains(b, `action="/confirm"`) {
		t.Fatalf("refused: %d %s", r.StatusCode, b)
	}
	if strings.Contains(b, "conf-") || strings.Contains(b, e.data) {
		t.Errorf("the scratch file name leaked: %s", b)
	}
	if !strings.Contains(b, "BAD = 1") {
		t.Error("the text to fix was not offered back")
	}
	if e.readConf(t) != orig || e.readBak("1") != "" {
		t.Error("a refused file changed something")
	}
	if ents, _ := os.ReadDir(filepath.Join(e.data, "tmp")); len(ents) != 0 {
		t.Errorf("scratch left: %v", ents)
	}
	// files that only lack certificate files are allowed, with the message shown
	text = strings.Replace(orig, "profile = www", "profile = www\n# NOCERT", 1)
	r = e.post(t, c, "/config/propose", url.Values{"csrf": {tok}, "sum": {sum}, "mode": {"raw"}, "text": {text}})
	if b = body(r); r.StatusCode != 200 || !strings.Contains(b, "cannot read the private key") || !strings.Contains(b, `action="/confirm"`) {
		t.Errorf("certificate-file problems must not block: %d %s", r.StatusCode, b)
	}
	if r := e.post(t, c, "/config/propose", url.Values{"csrf": {tok}, "sum": {sum}, "mode": {"raw"}, "text": {"a\x00b"}}); r.StatusCode != 400 {
		t.Errorf("a NUL: %d", r.StatusCode)
	}
}

func TestStaleFormAndBadEdits(t *testing.T) {
	e := setup(t)
	orig := e.readConf(t)
	c, tok := user(t, e, "mgr", pwM)
	page := body(mustGet(t, c, e.ts.URL+"/config"))
	sum := sumRx.FindStringSubmatch(page)[1]
	m := regexp.MustCompile(`name="set\.([0-9]+)\.keep"`).FindStringSubmatch(page)
	// the file changes on the server meanwhile
	os.WriteFile(e.conf, []byte(orig+"# edited elsewhere\n"), 0o600)
	if r := e.post(t, c, "/config/propose", url.Values{"csrf": {tok}, "sum": {sum}, "set." + m[1] + ".keep": {"9"}}); r.StatusCode != 409 {
		t.Errorf("stale form: %d", r.StatusCode)
	}
	os.WriteFile(e.conf, []byte(orig), 0o600)
	for name, v := range map[string]url.Values{
		"line break":     {"set." + m[1] + ".keep": {"1\nevil = 1"}},
		"wrong key":      {"set." + m[1] + ".sync": {"no"}},
		"bad line":       {"set.999.keep": {"1"}},
		"bad section":    {"new_kind": {"f5"}, "new_name": {"a b"}},
		"half section":   {"new_kind": {"f5"}},
		"add to nowhere": {"add_sect": {"f5:none"}, "add_key": {"host"}, "add_val": {"1.1.1.1"}},
		"bad key":        {"add_sect": {"defaults"}, "add_key": {"Bad Key"}, "add_val": {"1"}},
		"remove nothing": {"rm.f5:none": {"on"}},
	} {
		v.Set("csrf", tok)
		v.Set("sum", sum)
		if r := e.post(t, c, "/config/propose", v); r.StatusCode != 400 {
			t.Errorf("%s: %d", name, r.StatusCode)
		}
	}
	if e.readConf(t) != orig {
		t.Error("a refused edit changed the file")
	}
}

func TestFormAddAndRemove(t *testing.T) {
	e := setup(t)
	c, tok := user(t, e, "mgr", pwM)
	sum := sumRx.FindStringSubmatch(body(mustGet(t, c, e.ts.URL+"/config")))[1]
	r := e.post(t, c, "/config/propose", url.Values{"csrf": {tok}, "sum": {sum},
		"new_kind": {"f5"}, "new_name": {"f5b"},
		"add_sect": {"f5:f5b", "deploy:d", ""}, "add_key": {"host", "verify", ""}, "add_val": {"10.0.0.2", "10.1.1.1:443", ""},
		"rm.cert:c": {"on"}})
	b := body(r)
	if r.StatusCode != 200 {
		t.Fatalf("%d %s", r.StatusCode, b)
	}
	plan := planRx.FindStringSubmatch(b)[1]
	body(e.post(t, c, "/confirm", url.Values{"csrf": {tok}, "plan": {plan}}))
	got := e.readConf(t)
	for _, want := range []string{"[f5:f5b]\nhost = 10.0.0.2\n", "profile = www\nverify = 10.1.1.1:443\n", "# my configuration"} {
		if !strings.Contains(got, want) {
			t.Errorf("saved file lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "[cert:c]") || strings.Contains(got, "/srv/c/cert.pem") {
		t.Errorf("section not removed:\n%s", got)
	}
}

func TestRestoreFromBackup(t *testing.T) {
	e := setup(t)
	orig := e.readConf(t)
	c, tok := user(t, e, "mgr", pwM)
	if page := body(mustGet(t, c, e.ts.URL+"/config/backups")); !strings.Contains(page, "no backups yet") {
		t.Errorf("empty list: %s", page)
	}
	page := body(mustGet(t, c, e.ts.URL+"/config"))
	sum := sumRx.FindStringSubmatch(page)[1]
	m := regexp.MustCompile(`name="set\.([0-9]+)\.keep"`).FindStringSubmatch(page)
	b := body(e.post(t, c, "/config/propose", url.Values{"csrf": {tok}, "sum": {sum}, "set." + m[1] + ".keep": {"6"}}))
	body(e.post(t, c, "/confirm", url.Values{"csrf": {tok}, "plan": {planRx.FindStringSubmatch(b)[1]}}))

	page = html.UnescapeString(body(mustGet(t, c, e.ts.URL+"/config/backups")))
	if !strings.Contains(page, "Backup 1") || !strings.Contains(page, "- keep = 6") || !strings.Contains(page, "+ keep = 4") || strings.Contains(page, "Backup 2") {
		t.Fatalf("backups page: %s", page)
	}
	for _, n := range []string{"3", "0", "", "x"} {
		if r := e.post(t, c, "/config/restore", url.Values{"csrf": {tok}, "n": {n}}); r.StatusCode != 400 {
			t.Errorf("restore %q: %d", n, r.StatusCode)
		}
	}
	rb := body(e.post(t, c, "/config/restore", url.Values{"csrf": {tok}, "n": {"1"}}))
	if !strings.Contains(rb, "restore of backup 1") || !strings.Contains(rb, "Save the configuration") {
		t.Fatalf("restore review: %s", rb)
	}
	if strings.Contains(e.readConf(t), "keep = 4") {
		t.Fatal("restored before the confirm")
	}
	body(e.post(t, c, "/confirm", url.Values{"csrf": {tok}, "plan": {planRx.FindStringSubmatch(rb)[1]}}))
	if e.readConf(t) != orig {
		t.Errorf("the restored file differs from the original:\n%s", e.readConf(t))
	}
}

func TestDraftAndUnwritableFolder(t *testing.T) {
	e := setup(t)
	c, tok := user(t, e, "mgr", pwM)
	r := e.post(t, c, "/config/draft", url.Values{"csrf": {tok}, "bigip": {"f5a"}})
	if r.StatusCode != 303 {
		t.Fatalf("draft: %d", r.StatusCode)
	}
	e.waitJob(t, c, r.Header.Get("Location"))
	if !regexp.MustCompile(`--discover --f5 f5a --write-config ` + regexp.QuoteMeta(e.data) + `/drafts/draft-[0-9T]+Z\.conf --json`).MatchString(e.calls(t)) {
		t.Errorf("the draft ran as: %s", e.calls(t))
	}
	if r := e.post(t, c, "/config/draft", url.Values{"csrf": {tok}, "bigip": {"--all"}}); r.StatusCode != 400 {
		t.Errorf("draft with a bad name: %d", r.StatusCode)
	}
	for _, n := range []string{"../etc/passwd", "draft-1.conf", "..%2f..%2fx", "draft-20261217T000000Z.conf/../x"} {
		if r := mustGet(t, c, e.ts.URL+"/config/raw?draft="+n); r.StatusCode != 400 {
			t.Errorf("draft name %q: %d", n, r.StatusCode)
		}
	}
	os.MkdirAll(filepath.Join(e.data, "drafts"), 0o700)
	os.WriteFile(filepath.Join(e.data, "drafts", "draft-20261217T000000Z.conf"), []byte("[f5:zzz]\nhost = 1.2.3.4\n"), 0o600)
	if b := body(mustGet(t, c, e.ts.URL+"/config/raw?draft=draft-20261217T000000Z.conf")); !strings.Contains(b, "[f5:zzz]") || !strings.Contains(b, "not saved anywhere") {
		t.Errorf("draft in the editor: %s", b)
	}

	if os.Getuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	orig := e.readConf(t)
	dir := filepath.Dir(e.conf)
	os.Chmod(dir, 0o500)
	defer os.Chmod(dir, 0o700)
	b, st, _ := e.formEdit(t, "mgr", pwM, "6")
	if st != 200 {
		t.Fatalf("review: %d", st)
	}
	cc, ctok := user(t, e, "mgr", pwM)
	rr := e.post(t, cc, "/confirm", url.Values{"csrf": {ctok}, "plan": {planRx.FindStringSubmatch(b)[1]}})
	if pg := body(rr); rr.StatusCode != 500 || !strings.Contains(pg, "not writable") {
		t.Errorf("unwritable folder: %d %s", rr.StatusCode, pg)
	}
	os.Chmod(dir, 0o700)
	if e.readConf(t) != orig || e.readBak("1") != "" {
		t.Error("a failed save changed something")
	}
}

// A new machine's configuration holds only [defaults]: a BIG-IP, a certificate and a deployment can each be added
// with the form alone, from the SSH keys page (the first one) and the Configuration page.
func TestFirstBigIPFromTheForms(t *testing.T) {
	e := setup(t)
	os.WriteFile(e.conf, []byte("[defaults]\nkeep = 4\n"), 0o600)
	c, tok := user(t, e, "mgr", pwM)
	for i, add := range []struct {
		page string
		v    url.Values
		want string
	}{
		{"/ssh", url.Values{"new_kind": {"f5"}, "new_name": {"a"}, "new_key": {"host"}, "new_val": {"192.0.2.10"}}, "[f5:a]\nhost = 192.0.2.10\n"},
		{"/config", url.Values{"new_kind": {"cert"}, "new_name": {"w"}, "new_key": {"cert", "key", "", "chain"}, "new_val": {"/c/w/cert.pem", "/c/w/privkey.pem", "", "/c/w/chain.pem"}},
			"[cert:w]\ncert = /c/w/cert.pem\nkey = /c/w/privkey.pem\nchain = /c/w/chain.pem\n"},
	} {
		page := body(mustGet(t, c, e.ts.URL+add.page))
		m := sumRx.FindStringSubmatch(page)
		if m == nil || !strings.Contains(page, `name="new_key"`) || !strings.Contains(page, `name="new_val"`) {
			t.Fatalf("%d: %s has no form to add a section: %s", i, add.page, page)
		}
		add.v.Set("csrf", tok)
		add.v.Set("sum", m[1])
		b := body(e.post(t, c, "/config/propose", add.v))
		pm := planRx.FindStringSubmatch(b)
		if pm == nil {
			t.Fatalf("%d: refused: %s", i, b)
		}
		body(e.post(t, c, "/confirm", url.Values{"csrf": {tok}, "plan": {pm[1]}}))
		if got := e.readConf(t); !strings.Contains(got, add.want) {
			t.Errorf("%d: saved %q, want %q", i, got, add.want)
		}
	}
	sum := sumRx.FindStringSubmatch(body(mustGet(t, c, e.ts.URL+"/config")))[1]
	if r := e.post(t, c, "/config/propose", url.Values{"csrf": {tok}, "sum": {sum}, "new_kind": {"f5"}, "new_name": {"b"}, "new_key": {"host"}, "new_val": {"x\n[deploy:evil]"}}); r.StatusCode != 400 {
		t.Errorf("a line break in a new setting: %d", r.StatusCode)
	}
}

func TestDraftCertificatesGoBesideTheConfiguration(t *testing.T) {
	e := setup(t)
	c, _ := user(t, e, "mgr", pwM)
	d := filepath.Join(e.data, "drafts")
	os.MkdirAll(d, 0o700)
	text := "# Put this certificate's files in " + d + "/certs/incoming/w/ as cert.pem\n[cert:w]\ncert = " + d + "/certs/incoming/w/cert.pem\n"
	os.WriteFile(filepath.Join(d, "draft-20261221T000000Z.conf"), []byte(text), 0o600)
	b := html.UnescapeString(body(mustGet(t, c, e.ts.URL+"/config/raw?draft=draft-20261221T000000Z.conf")))
	if strings.Contains(b, d+"/certs") || !strings.Contains(b, "cert = "+filepath.Join(filepath.Dir(e.conf), "certs", "w", "cert.pem")) {
		t.Errorf("draft: %s", b)
	}
}

func TestUploadToAFolderTheServiceCannotWrite(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	e := setup(t)
	c, tok := user(t, e, "mgr", pwM)
	os.MkdirAll(e.dest, 0o700)
	os.Chmod(e.dest, 0o500)
	defer os.Chmod(e.dest, 0o700)
	if b := body(mustGet(t, c, e.ts.URL+"/certs")); !strings.Contains(b, "cannot write to "+e.dest) {
		t.Errorf("the page does not say so: %s", b)
	}
	if r := e.upload(t, c, map[string]string{"csrf": tok, "name": "c"}, map[string][]byte{"a": []byte("x")}); r.StatusCode != 400 || !strings.Contains(body(r), "cannot write to") {
		t.Errorf("upload: %d", r.StatusCode)
	}
}

func TestNothingToCheckIsNotAnAlert(t *testing.T) {
	e := setup(t)
	list := `{"schema":1,"status":"ok","exit_code":0,"deployments":[{"name":"d","enabled":false}]}`
	if err := os.WriteFile(e.srv.Runner.Script, []byte("#!/bin/sh\necho \"$*\" >>"+e.log+"\necho '"+list+"'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if !e.srv.runScheduled(context.Background()) || len(e.srv.Notify.Active(true)) != 0 || strings.Contains(e.calls(t), "--check") {
		t.Errorf("scheduled check: alerts %v, ran %s", e.srv.Notify.Active(true), e.calls(t))
	}
	c, tok := user(t, e, "usr", pwU)
	if r := e.post(t, c, "/check", url.Values{"csrf": {tok}}); r.StatusCode != 409 || !strings.Contains(body(r), "nothing to check yet") {
		t.Errorf("check by hand: %d", r.StatusCode)
	}
}
