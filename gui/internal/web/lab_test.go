//go:build !windows

package web

import (
	"archive/zip"
	"bytes"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lothortech/f5-cert-push/gui/internal/settings"
)

const labConf = `[defaults]
known_hosts_file = KH

[f5:f5a]
host = 10.0.0.1
ssh_key = /srv/keys/tool

[f5:f5b]
host = 10.0.0.2
ssh_key = /srv/keys/tool

[f5:other]
host = 10.0.0.3
ssh_key = /srv/keys/another

[f5:asadmin]
host = 10.0.0.4
user = admin
ssh_key = /srv/keys/tool
`

// labSetup is setup with two lab scripts that only record how they were called. The build one makes a lab
// folder like build-lab.sh does (with a link out of it, which must never be served); remove takes --local away.
func labSetup(t *testing.T, on bool) *env {
	t.Helper()
	e := setup(t)
	dir := filepath.Dir(e.conf)
	os.WriteFile(e.conf, []byte(strings.ReplaceAll(labConf, "KH", filepath.Join(dir, "known_hosts"))), 0o600)
	ld := filepath.Join(dir, "lab")
	os.MkdirAll(ld, 0o700)
	os.WriteFile(filepath.Join(ld, "build-lab.sh"), []byte(`echo "build $*" >> `+e.log+`
out=""; a=("$@"); for ((i = 0; i < ${#a[@]}; i++)); do [[ "${a[i]}" == --out ]] && out="${a[i+1]}"; done
mkdir -p "$out/received/app1" "$out/pki"; echo "f5-cert-push lab, built now" > "$out/lab-info.txt"
printf 'A=10.0.0.1\nVS1=10.9.0.201\nVS2=10.9.0.202\nVS3=10.9.0.203\n' > "$out/lab-env.sh"
echo CERTDATA > "$out/received/app1/app1.lab.test.crt"; ln -s /etc/passwd "$out/received/app1/evil"
echo "[+] the lab is ready"
[ -e `+filepath.Join(dir, "fail")+` ] && exit 1
exit 0
`), 0o600)
	os.WriteFile(filepath.Join(ld, "remove-lab.sh"), []byte(`echo "remove $*" >> `+e.log+`
a=("$@"); for ((i = 0; i < ${#a[@]}; i++)); do [[ "${a[i]}" == --local ]] && rm -rf -- "${a[i+1]}"; done
echo "[+] all lab items are gone"
exit 0
`), 0o600)
	e.srv.Runner.LabDir = ld
	st := settings.Default()
	st.Lab = on
	if err := e.srv.ApplySettings(st, false); err != nil {
		t.Fatal(err)
	}
	return e
}

func TestLabPagesAreOffByDefault(t *testing.T) {
	e := labSetup(t, false)
	c := client(t)
	e.login(t, c, "mgr", pwM)
	r, _ := c.Get(e.ts.URL + "/")
	if strings.Contains(body(r), `href="/lab"`) {
		t.Error("the Lab link shows while the lab pages are off")
	}
	r, _ = c.Get(e.ts.URL + "/lab")
	if b := body(r); r.StatusCode != 404 || !strings.Contains(b, "turned off") {
		t.Errorf("GET /lab while off: %d", r.StatusCode)
	}
	tok := e.csrf(t, c)
	r = e.post(t, c, "/lab/build", url.Values{"csrf": {tok}, "bigip": {"f5a"}, "confirm": {"f5a"}})
	if r.StatusCode != 404 || strings.Contains(e.calls(t), "build ") {
		t.Errorf("a build while off: %d, calls %q", r.StatusCode, e.calls(t))
	}
}

func TestLabPagesAreForManagerAndAdmins(t *testing.T) {
	e := labSetup(t, true)
	for _, u := range []struct{ n, p string }{{"usr", pwU}, {"view", pwV}} {
		c := client(t)
		e.login(t, c, u.n, u.p)
		r, _ := c.Get(e.ts.URL + "/")
		if strings.Contains(body(r), `href="/lab"`) {
			t.Errorf("%s sees the Lab link", u.n)
		}
		if r, _ := c.Get(e.ts.URL + "/lab"); r.StatusCode != 403 {
			t.Errorf("%s GET /lab: %d", u.n, r.StatusCode)
		}
	}
	c := client(t)
	e.login(t, c, "adm", pwA)
	r, _ := c.Get(e.ts.URL + "/")
	if !strings.Contains(body(r), `href="/lab"`) {
		t.Error("an admin does not see the Lab link")
	}
	if r, _ := c.Get(e.ts.URL + "/lab"); r.StatusCode != 200 {
		t.Errorf("admin GET /lab: %d", r.StatusCode)
	}
}

func TestLabBuildResetRemove(t *testing.T) {
	e := labSetup(t, true)
	c := client(t)
	e.login(t, c, "mgr", pwM)
	tok := e.csrf(t, c)
	data := e.srv.DataDir
	kh := filepath.Join(filepath.Dir(e.conf), "known_hosts")

	// refused: a wrong confirmation, a BIG-IP that is not root, two units reached differently, bad addresses
	for _, v := range []url.Values{
		{"bigip": {"f5a"}, "standby": {"f5b"}, "confirm": {"f5b"}},
		{"bigip": {"f5a"}, "confirm": {""}},
		{"bigip": {"asadmin"}, "confirm": {"asadmin"}},
		{"bigip": {"f5a"}, "standby": {"other"}, "confirm": {"f5a"}},
		{"bigip": {"f5a"}, "standby": {"f5a"}, "confirm": {"f5a"}},
		{"bigip": {"f5a"}, "confirm": {"f5a"}, "vs_ips": {"10.9.0.1,10.9.0.2"}},
		{"bigip": {"f5a"}, "confirm": {"f5a"}, "vs_ips": {"10.9.0.1,x,10.9.0.3"}},
		{"bigip": {"nosuch"}, "confirm": {"nosuch"}},
	} {
		v.Set("csrf", tok)
		r := e.post(t, c, "/lab/build", v)
		if b := body(r); r.StatusCode != 400 {
			t.Errorf("build %v: %d %s", v, r.StatusCode, b)
		}
	}
	if strings.Contains(e.calls(t), "build ") || e.srv.loadLabState() != nil {
		t.Fatalf("a refused build ran something: %q", e.calls(t))
	}

	// the build
	r := e.post(t, c, "/lab/build", url.Values{"csrf": {tok}, "bigip": {"f5a"}, "standby": {"f5b"}, "confirm": {" f5a "}, "vs_ips": {"10.9.0.201, 10.9.0.202, 10.9.0.203"}})
	if r.StatusCode != 303 {
		t.Fatalf("build: %d %s", r.StatusCode, body(r))
	}
	jb := e.waitJob(t, c, r.Header.Get("Location"))
	if !strings.Contains(jb, "Build the lab on f5a and f5b") || !strings.Contains(jb, "the lab is ready") || !strings.Contains(jb, "Finished.") {
		t.Errorf("build job page: %s", jb)
	}
	want := "build --yes --batch --host 10.0.0.1 --peer 10.0.0.2 --port 22 --user root --key /srv/keys/tool --known-hosts " + kh +
		" --no-tool-key --out " + filepath.Join(data, "lab") + " --vs-ips 10.9.0.201,10.9.0.202,10.9.0.203"
	if !strings.Contains(e.calls(t), want) {
		t.Errorf("build call:\n got %q\nwant %q", e.calls(t), want)
	}
	waitFor(t, func() bool { st := e.srv.loadLabState(); return st != nil && st.Built })

	// the page: the lab, its addresses, the files; no second build
	r, _ = c.Get(e.ts.URL + "/lab")
	b := body(r)
	for _, w := range []string{"The lab is built", "lab-vs1 10.9.0.201:443", "app1/app1.lab.test.crt", "Reset the lab", "Remove the lab"} {
		if !strings.Contains(b, w) {
			t.Errorf("the lab page lacks %q", w)
		}
	}
	if strings.Contains(b, `action="/lab/build"`) || strings.Contains(b, "app1/evil") {
		t.Error("the lab page offers a second build, or lists a link")
	}
	r = e.post(t, c, "/lab/build", url.Values{"csrf": {tok}, "bigip": {"f5a"}, "confirm": {"f5a"}})
	if r.StatusCode != 400 || strings.Count(e.calls(t), "build ") != 1 {
		t.Errorf("a second build: %d", r.StatusCode)
	}

	// downloads: received/ only, plain files only
	r, _ = c.Get(e.ts.URL + "/lab/file?f=app1/app1.lab.test.crt")
	if b := body(r); r.StatusCode != 200 || b != "CERTDATA\n" || !strings.Contains(r.Header.Get("Content-Disposition"), "attachment") {
		t.Errorf("download: %d %q", r.StatusCode, b)
	}
	for _, f := range []string{"app1/evil", "../lab-info.txt", "../../lab-state.json", "/etc/passwd", "app1/../../lab-info.txt", "app1"} {
		if r, _ := c.Get(e.ts.URL + "/lab/file?f=" + url.QueryEscape(f)); r.StatusCode != 404 {
			t.Errorf("download %q: %d", f, r.StatusCode)
		}
	}
	r, _ = c.Get(e.ts.URL + "/lab/received.zip")
	zb := []byte(body(r))
	zr, err := zip.NewReader(bytes.NewReader(zb), int64(len(zb)))
	if err != nil {
		t.Fatalf("zip: %v", err)
	}
	var names []string
	for _, f := range zr.File {
		names = append(names, f.Name)
	}
	if strings.Join(names, ",") != "received/app1/app1.lab.test.crt" {
		t.Errorf("zip holds %v", names)
	}

	// reset: confirmed with the lab's own BIG-IP, whatever the form says
	r = e.post(t, c, "/lab/reset", url.Values{"csrf": {tok}, "confirm": {"f5b"}})
	if r.StatusCode != 400 || strings.Contains(e.calls(t), "--reset") {
		t.Errorf("reset with a wrong confirmation: %d", r.StatusCode)
	}
	r = e.post(t, c, "/lab/reset", url.Values{"csrf": {tok}, "bigip": {"other"}, "confirm": {"f5a"}})
	if r.StatusCode != 303 {
		t.Fatalf("reset: %d %s", r.StatusCode, body(r))
	}
	e.waitJob(t, c, r.Header.Get("Location"))
	if !strings.Contains(e.calls(t), "remove --yes --batch --host 10.0.0.1 --peer 10.0.0.2 --port 22 --user root --key /srv/keys/tool --known-hosts "+kh+" --reset") {
		t.Errorf("reset call: %q", e.calls(t))
	}
	if st := e.srv.loadLabState(); st == nil || !st.Built {
		t.Error("a reset must keep the lab")
	}

	// remove: the lab's BIG-IPs, and the lab folder; then the state is gone and a build is offered again
	r = e.post(t, c, "/lab/remove", url.Values{"csrf": {tok}, "bigip": {"other"}, "confirm": {"f5a"}})
	if r.StatusCode != 303 {
		t.Fatalf("remove: %d %s", r.StatusCode, body(r))
	}
	e.waitJob(t, c, r.Header.Get("Location"))
	if !strings.Contains(e.calls(t), "remove --yes --batch --host 10.0.0.1 --peer 10.0.0.2 --port 22 --user root --key /srv/keys/tool --known-hosts "+kh+" --key-comment  --local "+filepath.Join(data, "lab")) {
		t.Errorf("remove call: %q", e.calls(t))
	}
	waitFor(t, func() bool { return e.srv.loadLabState() == nil })
	if e.srv.labExists() {
		t.Error("the lab folder is still there")
	}
	r, _ = c.Get(e.ts.URL + "/lab")
	if !strings.Contains(body(r), `action="/lab/build"`) {
		t.Error("no build is offered after the removal")
	}
	a := readFile(t, filepath.Join(data, "audit.log"))
	for _, w := range []string{"lab.build", "lab.reset", "lab.remove", "lab.refused", "lab.download"} {
		if !strings.Contains(a, w) {
			t.Errorf("the audit log lacks %s", w)
		}
	}
}

func TestLabBuildThatStopsKeepsTheState(t *testing.T) {
	e := labSetup(t, true)
	os.WriteFile(filepath.Join(filepath.Dir(e.conf), "fail"), nil, 0o600)
	c := client(t)
	e.login(t, c, "mgr", pwM)
	tok := e.csrf(t, c)
	r := e.post(t, c, "/lab/build", url.Values{"csrf": {tok}, "bigip": {"f5a"}, "confirm": {"f5a"}})
	if r.StatusCode != 303 {
		t.Fatalf("build: %d", r.StatusCode)
	}
	if jb := e.waitJob(t, c, r.Header.Get("Location")); !strings.Contains(jb, "did not finish cleanly") {
		t.Errorf("a failed build's page: %s", jb)
	}
	st := e.srv.loadLabState()
	if st == nil || st.Built {
		t.Fatalf("state after a failed build: %+v", st)
	}
	r, _ = c.Get(e.ts.URL + "/lab")
	b := body(r)
	if !strings.Contains(b, "build did not finish") || strings.Contains(b, `action="/lab/reset"`) || !strings.Contains(b, `action="/lab/remove"`) {
		t.Error("after a failed build the page must offer Remove only")
	}
	if r := e.post(t, c, "/lab/reset", url.Values{"csrf": {tok}, "confirm": {"f5a"}}); r.StatusCode != 400 {
		t.Errorf("reset of an unfinished lab: %d", r.StatusCode)
	}
}

func TestLabRemoveLeavesAStrangeFolderAlone(t *testing.T) {
	e := labSetup(t, true)
	d := filepath.Join(e.srv.DataDir, "lab")
	os.MkdirAll(d, 0o700)
	os.WriteFile(filepath.Join(d, "mine.txt"), []byte("keep"), 0o600)
	c := client(t)
	e.login(t, c, "mgr", pwM)
	tok := e.csrf(t, c)
	r := e.post(t, c, "/lab/remove", url.Values{"csrf": {tok}, "bigip": {"f5a"}, "confirm": {"f5a"}})
	if r.StatusCode != 400 || strings.Contains(e.calls(t), "remove ") {
		t.Errorf("remove with a folder build-lab.sh did not make: %d", r.StatusCode)
	}
	if readFile(t, filepath.Join(d, "mine.txt")) != "keep" {
		t.Error("the folder was touched")
	}
	// an empty leftover is cleared, and the BIG-IPs chosen are used when no lab is recorded
	os.Remove(filepath.Join(d, "mine.txt"))
	r = e.post(t, c, "/lab/remove", url.Values{"csrf": {tok}, "bigip": {"f5a"}, "confirm": {"f5a"}})
	if r.StatusCode != 303 {
		t.Fatalf("remove: %d %s", r.StatusCode, body(r))
	}
	e.waitJob(t, c, r.Header.Get("Location"))
	if c := e.calls(t); !strings.Contains(c, "remove --yes --batch --host 10.0.0.1 --port 22") || strings.Contains(c, "--local") {
		t.Errorf("remove call: %q", c)
	}
}

func TestSettingsTurnTheLabPagesOnAndOff(t *testing.T) {
	e := labSetup(t, false)
	c, tok := user(t, e, "mgr", pwM)
	if b := body(mustGet(t, c, e.ts.URL+"/settings")); !strings.Contains(b, `name="lab" value="yes"`) || strings.Contains(b, `value="yes" checked`) {
		t.Error("the settings page must show the lab switch, off")
	}
	v := settingsForm(tok, "127.0.0.1", "9446", "", "off")
	v.Set("lab", "yes")
	if r := e.post(t, c, "/settings", v); r.StatusCode != 200 {
		t.Fatalf("save: %d", r.StatusCode)
	}
	if st, _ := settings.Load(filepath.Join(e.data, "settings.json")); !st.Lab || !e.srv.acc.labOn() {
		t.Error("the lab switch was not saved and applied")
	}
	if r := mustGet(t, c, e.ts.URL+"/lab"); r.StatusCode != 200 {
		t.Errorf("GET /lab after turning it on: %d", r.StatusCode)
	}
	v.Del("lab")
	e.post(t, c, "/settings", v)
	if e.srv.acc.labOn() {
		t.Error("the lab switch stays on")
	}
	if !strings.Contains(readFile(t, filepath.Join(e.data, "audit.log")), "lab on") {
		t.Error("the audit log does not record the lab switch")
	}
}
