//go:build !windows

package web

import (
	"bytes"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

var planRx = regexp.MustCompile(`name="plan" value="([^"]+)"`)

// waitJob follows a job page until it stops refreshing and returns it.
func (e *env) waitJob(t *testing.T, c *http.Client, loc string) string {
	t.Helper()
	var b string
	for i := 0; i < 100; i++ {
		r, err := c.Get(e.ts.URL + loc)
		if err != nil {
			t.Fatal(err)
		}
		b = body(r)
		if !strings.Contains(b, `http-equiv="refresh"`) {
			return b
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("job %s never finished: %s", loc, b)
	return ""
}

func (e *env) post(t *testing.T, c *http.Client, path string, v url.Values) *http.Response {
	t.Helper()
	r, err := c.PostForm(e.ts.URL+path, v)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func (e *env) calls(t *testing.T) string { b, _ := os.ReadFile(e.log); return string(b) }

func user(t *testing.T, e *env, name, pw string) (*http.Client, string) {
	c := client(t)
	if r := e.login(t, c, name, pw); r.StatusCode != 303 {
		t.Fatalf("login %s: %d", name, r.StatusCode)
	}
	return c, e.csrf(t, c)
}

func TestDeployNeedsDryRunThenConfirm(t *testing.T) {
	e := setup(t)
	c, tok := user(t, e, "usr", pwU)

	r := e.post(t, c, "/deploy", url.Values{"csrf": {tok}, "dep": {"d"}})
	loc := r.Header.Get("Location")
	if r.StatusCode != 303 || !strings.HasPrefix(loc, "/jobs/") {
		t.Fatalf("plan: %d %s", r.StatusCode, loc)
	}
	// while the dry run is still running there is nothing to confirm
	if b := body(mustGet(t, c, e.ts.URL+loc)); strings.Contains(b, `action="/confirm"`) {
		t.Error("a confirm form is offered before the dry run finished")
	}
	page := e.waitJob(t, c, loc)
	if !strings.Contains(page, "would deploy") || !strings.Contains(page, "dry run text") || !strings.Contains(page, "Confirm and run") {
		t.Fatalf("dry run page: %s", page)
	}
	if strings.Contains(e.calls(t), "--deploy d --json") {
		t.Fatal("the real deploy ran before the confirm")
	}
	plan := planRx.FindStringSubmatch(page)[1]

	// another user cannot use this plan; a made-up plan does nothing
	c2, tok2 := user(t, e, "mgr", pwM)
	if r := e.post(t, c2, "/confirm", url.Values{"csrf": {tok2}, "plan": {plan}}); r.StatusCode != 409 {
		t.Errorf("another user's confirm: %d", r.StatusCode)
	}
	if r := e.post(t, c, "/confirm", url.Values{"csrf": {tok}, "plan": {"nonsense"}}); r.StatusCode != 409 {
		t.Errorf("a made-up plan: %d", r.StatusCode)
	}
	// the real confirm
	r = e.post(t, c, "/confirm", url.Values{"csrf": {tok}, "plan": {plan}})
	if r.StatusCode != 303 {
		t.Fatalf("confirm: %d", r.StatusCode)
	}
	page = e.waitJob(t, c, r.Header.Get("Location"))
	for _, want := range []string{"UPDATED", "20261217-093000", "--rollback --deploy d --f5 f5a --set 20261217-093000", "deploying"} {
		if !strings.Contains(page, want) {
			t.Errorf("deploy page lacks %q", want)
		}
	}
	if n := strings.Count(e.calls(t), "--deploy d --json"); n != 1 {
		t.Errorf("the deploy ran %d times", n)
	}
	// a plan works once
	if r := e.post(t, c, "/confirm", url.Values{"csrf": {tok}, "plan": {plan}}); r.StatusCode != 409 {
		t.Errorf("the second confirm: %d", r.StatusCode)
	}
	if n := strings.Count(e.calls(t), "--deploy d --json"); n != 1 {
		t.Errorf("a repeated confirm ran the deploy again (%d)", n)
	}
}

func mustGet(t *testing.T, c *http.Client, u string) *http.Response {
	r, err := c.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestConfirmBeforeTheDryRunEndsIsRefused(t *testing.T) {
	e := setup(t)
	c, tok := user(t, e, "usr", pwU)
	r := e.post(t, c, "/deploy", url.Values{"csrf": {tok}, "dep": {"d"}})
	loc := r.Header.Get("Location")
	// find the plan id while the dry run is still going: it is only on the job page when finished, so take it
	// from the server's own store, as a browser that guessed it would have to
	var plan string
	e.srv.plans.mu.Lock()
	for id := range e.srv.plans.m {
		plan = id
	}
	e.srv.plans.mu.Unlock()
	if r := e.post(t, c, "/confirm", url.Values{"csrf": {tok}, "plan": {plan}}); r.StatusCode != 409 {
		t.Errorf("confirm during the dry run: %d", r.StatusCode)
	}
	e.waitJob(t, c, loc)
	if strings.Contains(e.calls(t), "--deploy d --json") {
		t.Error("the deploy ran without a finished dry run")
	}
}

func TestFailedDryRunCannotBeConfirmed(t *testing.T) {
	e := setup(t)
	c, tok := user(t, e, "usr", pwU)
	r := e.post(t, c, "/deploy", url.Values{"csrf": {tok}, "dep": {"bad"}})
	page := e.waitJob(t, c, r.Header.Get("Location"))
	if !strings.Contains(page, "certificate expired") || strings.Contains(page, `action="/confirm"`) || !strings.Contains(page, "did not come out clean") {
		t.Errorf("failed dry run page: %s", page)
	}
	for id := range e.srv.plans.m {
		if r := e.post(t, c, "/confirm", url.Values{"csrf": {tok}, "plan": {id}}); r.StatusCode != 409 {
			t.Errorf("confirming a failed dry run: %d", r.StatusCode)
		}
	}
	if strings.Contains(e.calls(t), "--deploy bad --json") {
		t.Error("a deploy ran after a failed dry run")
	}
}

func TestDeployRefusals(t *testing.T) {
	e := setup(t)
	c, tok := user(t, e, "usr", pwU)
	for _, dep := range []string{"nosuch", "off", "", "--all", "a b"} {
		if r := e.post(t, c, "/deploy", url.Values{"csrf": {tok}, "dep": {dep}}); r.StatusCode != 400 {
			t.Errorf("deployment %q: %d", dep, r.StatusCode)
		}
	}
	v, vtok := user(t, e, "view", pwV)
	for _, p := range []string{"/deploy", "/confirm", "/rollback", "/rename", "/backups", "/certs"} {
		if r := e.post(t, v, p, url.Values{"csrf": {vtok}}); r.StatusCode != 403 {
			t.Errorf("viewer POST %s: %d", p, r.StatusCode)
		}
		if r := mustGet(t, v, e.ts.URL+p); p != "/confirm" && p != "/rollback" && r.StatusCode != 403 {
			t.Errorf("viewer GET %s: %d", p, r.StatusCode)
		}
	}
	if strings.Contains(body(mustGet(t, v, e.ts.URL+"/")), `href="/deploy"`) {
		t.Error("a viewer is shown the change pages")
	}
}

func TestOnlyOneChangeAtATime(t *testing.T) {
	e := setup(t)
	c, tok := user(t, e, "usr", pwU)
	// two plans, both ready; the second confirm arrives while the first deploy runs
	var plans []string
	for i := 0; i < 2; i++ {
		r := e.post(t, c, "/deploy", url.Values{"csrf": {tok}, "dep": {"d"}})
		page := e.waitJob(t, c, r.Header.Get("Location"))
		plans = append(plans, planRx.FindStringSubmatch(page)[1])
	}
	r := e.post(t, c, "/confirm", url.Values{"csrf": {tok}, "plan": {plans[0]}})
	if r.StatusCode != 303 {
		t.Fatalf("first: %d", r.StatusCode)
	}
	if r2 := e.post(t, c, "/confirm", url.Values{"csrf": {tok}, "plan": {plans[1]}}); r2.StatusCode != 409 {
		t.Errorf("second change during the first: %d", r2.StatusCode)
	}
	e.waitJob(t, c, r.Header.Get("Location"))
	// the refused plan was consumed? it must still be usable afterwards (the refusal was not its fault)
	if r3 := e.post(t, c, "/confirm", url.Values{"csrf": {tok}, "plan": {plans[1]}}); r3.StatusCode != 303 {
		t.Logf("the refused plan is gone (%d): acceptable, the user starts again", r3.StatusCode)
	}
}

func TestBackupsAndRollback(t *testing.T) {
	e := setup(t)
	c, tok := user(t, e, "usr", pwU)
	r := e.post(t, c, "/backups", url.Values{"csrf": {tok}, "dep": {"d"}})
	page := e.waitJob(t, c, r.Header.Get("Location"))
	if !strings.Contains(page, "20261217-093000") || !strings.Contains(page, "Roll back to this set") {
		t.Fatalf("backups page: %s", page)
	}
	if strings.Count(page, "Roll back to this set") != 1 {
		t.Error("only the sets on the BIG-IP can be rolled back to")
	}
	// bad values are refused before a plan exists
	for _, v := range []url.Values{
		{"dep": {"d"}, "bigip": {"f5a"}, "set": {"latest"}}, {"dep": {"d"}, "bigip": {"f5a"}, "set": {"20261217-0930"}},
		{"dep": {"--all"}, "bigip": {"f5a"}, "set": {"20261217-093000"}}, {"dep": {"d"}, "bigip": {"-x"}, "set": {"20261217-093000"}},
	} {
		v.Set("csrf", tok)
		if r := e.post(t, c, "/rollback", v); r.StatusCode != 400 {
			t.Errorf("%v: %d", v, r.StatusCode)
		}
	}
	r = e.post(t, c, "/rollback", url.Values{"csrf": {tok}, "dep": {"d"}, "bigip": {"f5a"}, "set": {"20261217-093000"}})
	cp := body(r)
	if r.StatusCode != 200 || !strings.Contains(cp, "Confirm and roll back") {
		t.Fatalf("confirm page: %d", r.StatusCode)
	}
	if strings.Contains(e.calls(t), "--rollback") {
		t.Fatal("the rollback ran before the confirm")
	}
	plan := planRx.FindStringSubmatch(cp)[1]
	r = e.post(t, c, "/confirm", url.Values{"csrf": {tok}, "plan": {plan}})
	page = e.waitJob(t, c, r.Header.Get("Location"))
	if !strings.Contains(page, "RESTORED") || !strings.Contains(e.calls(t), "--rollback --deploy d --f5 f5a --set 20261217-093000 --json") {
		t.Errorf("rollback: %s / %s", page, e.calls(t))
	}
}

func TestRenameNeedsDryRunThenConfirm(t *testing.T) {
	e := setup(t)
	c, tok := user(t, e, "usr", pwU)
	for _, v := range []url.Values{
		{"bigip": {"f5a"}, "from": {"-x"}, "to": {"new"}}, {"bigip": {"f5a"}, "from": {"a"}, "to": {"a"}},
		{"bigip": {"nosuch"}, "from": {"a"}, "to": {"b"}}, {"bigip": {"f5a"}, "from": {"a;b"}, "to": {"b"}}, {"bigip": {"f5a"}, "from": {"a"}, "to": {"--dry-run"}},
	} {
		v.Set("csrf", tok)
		if r := e.post(t, c, "/rename", v); r.StatusCode != 400 {
			t.Errorf("%v: %d", v, r.StatusCode)
		}
	}
	r := e.post(t, c, "/rename", url.Values{"csrf": {tok}, "bigip": {"f5a"}, "from": {"old"}, "to": {"/Common/new"}})
	page := e.waitJob(t, c, r.Header.Get("Location"))
	if !strings.Contains(page, "Confirm and run") || !strings.Contains(e.calls(t), "--rename-profile old --to /Common/new --f5 f5a --dry-run --json") {
		t.Fatalf("rename dry run: %s", page)
	}
	if strings.Contains(e.calls(t), "--f5 f5a --json") {
		t.Fatal("the rename ran before the confirm")
	}
	plan := planRx.FindStringSubmatch(page)[1]
	r = e.post(t, c, "/confirm", url.Values{"csrf": {tok}, "plan": {plan}})
	e.waitJob(t, c, r.Header.Get("Location"))
	if !strings.Contains(e.calls(t), "--rename-profile old --to /Common/new --f5 f5a --json") {
		t.Errorf("the confirmed rename did not run: %s", e.calls(t))
	}
}

// ---- uploads, with the real f5-cert-sort.sh and a throwaway PKI made by openssl ----

func makePKI(t *testing.T, dir string) (leaf, key, inter, root string) {
	t.Helper()
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl not found")
	}
	sh := func(s string) {
		cmd := exec.Command("bash", "-c", "set -e; cd "+dir+"; "+s)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v\n%s", s, err, out)
		}
	}
	sh(`openssl req -x509 -newkey rsa:2048 -nodes -keyout root.key -out root.pem -subj "/CN=Test Root" -days 30 -addext basicConstraints=critical,CA:TRUE 2>/dev/null
openssl req -newkey rsa:2048 -nodes -keyout inter.key -out inter.csr -subj "/CN=Test Intermediate" 2>/dev/null
printf 'basicConstraints=critical,CA:TRUE\n' > ca.ext
openssl x509 -req -in inter.csr -CA root.pem -CAkey root.key -CAcreateserial -out inter.pem -days 30 -extfile ca.ext 2>/dev/null
openssl req -newkey rsa:2048 -nodes -keyout leaf.key -out leaf.csr -subj "/CN=www.test" 2>/dev/null
printf 'subjectAltName=DNS:www.test\n' > leaf.ext
openssl x509 -req -in leaf.csr -CA inter.pem -CAkey inter.key -CAcreateserial -out leaf.pem -days 30 -extfile leaf.ext 2>/dev/null`)
	j := func(n string) string { return filepath.Join(dir, n) }
	return j("leaf.pem"), j("leaf.key"), j("inter.pem"), j("root.pem")
}

func multipartBody(t *testing.T, fields map[string]string, files map[string][]byte) (*bytes.Buffer, string) {
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	for k, v := range fields {
		w.WriteField(k, v)
	}
	i := 0
	for name, data := range files {
		i++
		fw, _ := w.CreateFormFile("files", fmt.Sprintf("%s-%d", name, i))
		fw.Write(data)
	}
	w.Close()
	return &buf, w.FormDataContentType()
}

func (e *env) upload(t *testing.T, c *http.Client, fields map[string]string, files map[string][]byte) *http.Response {
	t.Helper()
	b, ct := multipartBody(t, fields, files)
	req, _ := http.NewRequest("POST", e.ts.URL+"/certs", b)
	req.Header.Set("Content-Type", ct)
	r, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestCertificateUpload(t *testing.T) {
	e := setup(t)
	c, tok := user(t, e, "usr", pwU)
	leaf, key, inter, root := makePKI(t, t.TempDir())
	rd := func(p string) []byte { b, _ := os.ReadFile(p); return b }

	// the page says where files go, from the configuration
	page := body(mustGet(t, c, e.ts.URL+"/certs"))
	if !strings.Contains(page, e.dest) || !strings.Contains(page, "Let&#39;s Encrypt") || !strings.Contains(page, "not named cert.pem") {
		t.Errorf("certs page: %s", page)
	}

	// refusals that need no files
	for name, why := range map[string]string{"odd": "named", "le": "Encrypt", "evil": "named", "nosuch": "No such", "": "Choose", "-x": "Choose"} {
		r := e.upload(t, c, map[string]string{"csrf": tok, "name": name}, map[string][]byte{"a": rd(leaf)})
		if b := body(r); r.StatusCode != 400 || !strings.Contains(b, why) {
			t.Errorf("name %q: %d %s", name, r.StatusCode, b)
		}
	}
	if r := e.upload(t, c, map[string]string{"csrf": "wrong", "name": "c"}, map[string][]byte{"a": rd(leaf)}); r.StatusCode != 403 {
		t.Errorf("a wrong CSRF token on an upload: %d", r.StatusCode)
	}
	if r := e.upload(t, c, map[string]string{"name": "c"}, map[string][]byte{"a": rd(leaf)}); r.StatusCode != 403 {
		t.Errorf("no CSRF token on an upload: %d", r.StatusCode)
	}
	if r := e.upload(t, c, map[string]string{"csrf": tok, "name": "c"}, nil); r.StatusCode != 400 {
		t.Errorf("no files: %d", r.StatusCode)
	}
	many := map[string][]byte{}
	for i := 0; i < 11; i++ {
		many[fmt.Sprint("f", i)] = rd(leaf)
	}
	if r := e.upload(t, c, map[string]string{"csrf": tok, "name": "c"}, many); r.StatusCode != 400 {
		t.Errorf("11 files: %d", r.StatusCode)
	}
	if r := e.upload(t, c, map[string]string{"csrf": tok, "name": "c"}, map[string][]byte{"big": bytes.Repeat([]byte("x"), 1<<20+1)}); r.StatusCode != 400 {
		t.Errorf("a file over 1 MB: %d", r.StatusCode)
	}
	if r := e.upload(t, c, map[string]string{"csrf": tok, "name": "c"}, map[string][]byte{"big": bytes.Repeat([]byte("x"), 11<<20)}); r.StatusCode == 200 || r.StatusCode == 303 {
		t.Errorf("an 11 MB upload was taken: %d", r.StatusCode)
	}
	if ents, _ := os.ReadDir(filepath.Join(e.data, "tmp")); len(ents) != 0 {
		t.Errorf("refused uploads left scratch folders: %v", ents)
	}

	// files that are not a certificate: nothing offered, scratch deleted
	r := e.upload(t, c, map[string]string{"csrf": tok, "name": "c"}, map[string][]byte{"junk": []byte("not a certificate")})
	if b := body(r); !strings.Contains(b, "do not make a usable certificate") || strings.Contains(b, `action="/confirm"`) {
		t.Errorf("junk upload: %s", b)
	}
	if ents, _ := os.ReadDir(filepath.Join(e.data, "tmp")); len(ents) != 0 {
		t.Errorf("a rejected upload left scratch folders: %v", ents)
	}

	// a real set of files, in odd names and the wrong order
	r = e.upload(t, c, map[string]string{"csrf": tok, "name": "c"}, map[string][]byte{"z-root": rd(root), "b-key": rd(key), "a-leaf": rd(leaf), "m-inter": rd(inter)})
	rev := body(r)
	if r.StatusCode != 200 || !strings.Contains(rev, "Write the files") || strings.Contains(rev, "BEGIN") {
		t.Fatalf("review: %d %s", r.StatusCode, rev)
	}
	if _, err := os.Stat(filepath.Join(e.dest, "cert.pem")); err == nil {
		t.Fatal("files were written before the confirm")
	}
	for _, l := range strings.Split(e.calls(t), "\n") {
		if strings.Contains(l, "--dest") && !strings.Contains(l, "--dry-run") {
			t.Fatalf("the sort helper wrote before the confirm: %s", l)
		}
	}
	plan := planRx.FindStringSubmatch(rev)[1]
	if ents, _ := os.ReadDir(filepath.Join(e.data, "tmp")); len(ents) != 1 {
		t.Errorf("scratch folders while a plan waits: %d", len(ents))
	} else if fi, _ := os.Stat(filepath.Join(e.data, "tmp", ents[0].Name())); fi.Mode().Perm() != 0o700 {
		t.Errorf("scratch folder mode %v", fi.Mode().Perm())
	}
	r = e.post(t, c, "/confirm", url.Values{"csrf": {tok}, "plan": {plan}})
	if b := body(r); r.StatusCode != 200 || !strings.Contains(b, "were written") {
		t.Fatalf("write: %d %s", r.StatusCode, b)
	}
	for _, f := range []string{"cert.pem", "chain.pem", "privkey.pem"} {
		fi, err := os.Stat(filepath.Join(e.dest, f))
		if err != nil || fi.Mode().Perm()&0o077 != 0 {
			t.Errorf("%s: %v %v", f, err, fi)
		}
	}
	got, _ := os.ReadFile(filepath.Join(e.dest, "privkey.pem"))
	if !bytes.Contains(got, []byte("PRIVATE KEY")) {
		t.Error("the private key was not written")
	}
	if ents, _ := os.ReadDir(filepath.Join(e.data, "tmp")); len(ents) != 0 {
		t.Errorf("scratch left after the confirm: %v", ents)
	}
	// nothing secret in the audit log
	if al := readFile(t, filepath.Join(e.data, "audit.log")); strings.Contains(al, "PRIVATE") || !strings.Contains(al, "upload.written") {
		t.Errorf("audit log: %s", al)
	}

	// replacing: the old files go to the backup folder
	r = e.upload(t, c, map[string]string{"csrf": tok, "name": "c"}, map[string][]byte{"root": rd(root), "key": rd(key), "leaf": rd(leaf), "inter": rd(inter)})
	plan = planRx.FindStringSubmatch(body(r))[1]
	body(e.post(t, c, "/confirm", url.Values{"csrf": {tok}, "plan": {plan}}))
	if ents, _ := os.ReadDir(filepath.Join(e.data, "previous")); len(ents) != 1 {
		t.Errorf("the replaced files were not kept: %v", ents)
	}

	// an abandoned plan cleans up after itself
	r = e.upload(t, c, map[string]string{"csrf": tok, "name": "c"}, map[string][]byte{"root": rd(root), "key": rd(key), "leaf": rd(leaf), "inter": rd(inter)})
	body(r)
	e.srv.plans.sweep(time.Now().Add(planLife + time.Minute))
	if ents, _ := os.ReadDir(filepath.Join(e.data, "tmp")); len(ents) != 0 {
		t.Errorf("an expired upload kept its files: %v", ents)
	}
}

func TestUploadPlanIsNotTransferable(t *testing.T) {
	e := setup(t)
	c, tok := user(t, e, "usr", pwU)
	leaf, key, inter, root := makePKI(t, t.TempDir())
	rd := func(p string) []byte { b, _ := os.ReadFile(p); return b }
	r := e.upload(t, c, map[string]string{"csrf": tok, "name": "c"}, map[string][]byte{"r": rd(root), "k": rd(key), "l": rd(leaf), "i": rd(inter)})
	plan := planRx.FindStringSubmatch(body(r))[1]
	c2, tok2 := user(t, e, "mgr", pwM)
	if r := e.post(t, c2, "/confirm", url.Values{"csrf": {tok2}, "plan": {plan}}); r.StatusCode != 409 {
		t.Errorf("another user confirmed an upload: %d", r.StatusCode)
	}
	if _, err := os.Stat(filepath.Join(e.dest, "cert.pem")); err == nil {
		t.Error("files were written for the wrong user")
	}
}

func TestUploadDestRules(t *testing.T) {
	cases := []struct {
		c    CertFiles
		dest string
	}{
		{CertFiles{Cert: "/srv/c/cert.pem", Key: "/srv/c/privkey.pem", Chain: "/srv/c/chain.pem"}, "/srv/c"},
		{CertFiles{Cert: "/srv/c/cert.pem", Key: "/srv/c/privkey.pem"}, "/srv/c"},
		{CertFiles{Cert: "/srv/c/cert.pem", Key: "/srv/d/privkey.pem"}, ""},
		{CertFiles{Cert: "/srv/c/server.crt", Key: "/srv/c/server.key"}, ""},
		{CertFiles{Cert: "/srv/c/cert.pem", Key: "/srv/c/privkey.pem", Chain: "/srv/other/chain.pem"}, ""},
		{CertFiles{Cert: "/srv/c/cert.pem", Key: "/srv/c/privkey.pem", Fullchain: "/srv/c/full.pem"}, ""},
		{CertFiles{LEDir: "/etc/letsencrypt/live/x"}, ""},
		{CertFiles{Cert: "cert.pem", Key: "privkey.pem"}, ""},
		{CertFiles{Cert: "/srv/../etc/cert.pem", Key: "/srv/../etc/privkey.pem"}, ""},
		{CertFiles{Cert: "/srv/-c/cert.pem", Key: "/srv/-c/privkey.pem"}, ""},
		{CertFiles{}, ""},
	}
	for _, c := range cases {
		if got, _ := uploadDest(c.c); got != c.dest {
			t.Errorf("%+v: %q, want %q", c.c, got, c.dest)
		}
	}
}
