package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/lothortech/f5-cert-push/gui/internal/conf"
	"github.com/lothortech/f5-cert-push/gui/internal/sshkey"
)

func (s *Server) keyDir() string { return filepath.Join(s.DataDir, "keys") }

// f5s reads the BIG-IPs from the configuration, with the tool's defaults filled in.
func (s *Server) f5s() ([]conf.F5, string, error) {
	cur, _, err := s.readConf()
	if err != nil {
		return nil, "", err
	}
	return conf.Parse(cur).F5s(), cur, nil
}

func (s *Server) f5(name string) (*conf.F5, string, error) {
	all, cur, err := s.f5s()
	if err != nil {
		return nil, "", err
	}
	for i := range all {
		if all[i].Name == name {
			return &all[i], cur, nil
		}
	}
	return nil, "", errors.New("no such BIG-IP in the configuration")
}

// knownHostsFor is the file the tool pins this BIG-IP's host key in: its own setting, else the default
// of the account that runs the tool (this service).
func (s *Server) knownHostsFor(f conf.F5) (string, error) {
	if f.KnownHosts != "" {
		// the configuration can be edited by any admin: it may not point this page at our own data folder
		// (the accounts, the audit log, the keys) or at anything that is not a plain file. Both sides are
		// resolved through links first, and anything that cannot be resolved is refused.
		p := filepath.Clean(f.KnownHosts)
		if !filepath.IsAbs(p) {
			return "", errors.New("known_hosts_file must be an absolute path")
		}
		realData, err := filepath.EvalSymlinks(s.DataDir)
		if err != nil {
			return "", errors.New("the data folder cannot be resolved")
		}
		realDir, err := resolveExisting(filepath.Dir(p))
		if err != nil {
			return "", errors.New("known_hosts_file's folder cannot be resolved")
		}
		if rel, err := filepath.Rel(realData, filepath.Join(realDir, filepath.Base(p))); err != nil || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))) {
			return "", errors.New("known_hosts_file may not be inside this service's data folder")
		}
		if fi, err := os.Lstat(p); err == nil && !fi.Mode().IsRegular() {
			return "", errors.New("known_hosts_file is not a plain file")
		}
		return p, nil
	}
	h, err := os.UserHomeDir()
	if err != nil {
		return "", errors.New("the service has no home folder: set known_hosts_file in the configuration")
	}
	return filepath.Join(h, ".ssh", "known_hosts"), nil
}

func (s *Server) target(f conf.F5) (sshkey.Target, error) {
	kh, err := s.knownHostsFor(f)
	if err != nil {
		return sshkey.Target{}, err
	}
	return sshkey.Target{Host: f.Host, Port: f.Port, User: f.User, KnownHosts: kh}, nil
}

type sshRow struct {
	conf.F5
	KeyName    string // the key in the key folder that SSHKey points at, if it is one of ours
	HostKey    string // pinned | unknown | changed | "" (not checked)
	KnownHosts string
}

type sshView struct {
	Keys    []*sshkey.Key
	Rows    []sshRow
	Err     string
	Host    string // this server's name, for the key comment
	Sum     string // the configuration's checksum, for the "Add a BIG-IP" form
	Add     string // an address to put in that form
	Missing []missingPeer
}

func (s *Server) getSSH(w http.ResponseWriter, r *http.Request, ss *session) {
	v := sshView{Keys: sshkey.List(s.keyDir())}
	v.Host, _ = os.Hostname()
	f5s, cur, err := s.f5s()
	if err != nil {
		v.Err = err.Error()
	} else {
		v.Sum = conf.Checksum(cur)
	}
	_, v.Missing = haPairs(f5s, s.loadHA())
	if a, err := netip.ParseAddr(r.URL.Query().Get("add")); err == nil {
		v.Add = a.String()
	}
	for _, f := range f5s {
		row := sshRow{F5: f}
		if filepath.Dir(f.SSHKey) == s.keyDir() {
			row.KeyName = filepath.Base(f.SSHKey)
		}
		row.KnownHosts, _ = s.knownHostsFor(f)
		v.Rows = append(v.Rows, row)
	}
	s.render(w, "ssh", http.StatusOK, s.pageFor(ss, "SSH keys", v))
}

func (s *Server) postSSHKey(w http.ResponseWriter, r *http.Request, ss *session) {
	name, typ := r.PostForm.Get("name"), r.PostForm.Get("type")
	host, _ := os.Hostname()
	k, err := sshkey.Generate(s.keyDir(), name, typ, "f5-cert-push@"+host)
	if err != nil {
		s.audit.log("ssh.key.refused", ss.User, clientAddr(r), err.Error())
		s.refuse(w, ss, http.StatusBadRequest, err.Error())
		return
	}
	s.audit.log("ssh.key.created", ss.User, clientAddr(r), k.Name+" "+k.Type+" "+k.Fingerprint)
	http.Redirect(w, r, "/ssh/key?name="+k.Name, http.StatusSeeOther)
}

type keyView struct {
	Key     *sshkey.Key
	Console string
	Bigips  []conf.F5
	F5      string
	CLI     string
	Err     string
}

// authorizeCommand is the console command with this service's own folder and configuration, so it works as it is
// pasted wherever they are.
func (s *Server) authorizeCommand(f5, key string) string {
	return fmt.Sprintf("sudo f5-cert-push-gui authorize-key --data %s --config %s --f5 %s --key %s", shellWord(s.DataDir), shellWord(s.confPath()), f5, key)
}

var plainWord = regexp.MustCompile(`^[A-Za-z0-9._/+@=,:~-]+$`)

func shellWord(s string) string {
	if plainWord.MatchString(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// getSSHKey shows the public key, the exact line and command to put it on a BIG-IP by hand, and the
// console command for "do it for me".
func (s *Server) getSSHKey(w http.ResponseWriter, r *http.Request, ss *session) {
	k, err := sshkey.Load(s.keyDir(), r.URL.Query().Get("name"))
	if err != nil {
		s.refuse(w, ss, http.StatusNotFound, "No such key.")
		return
	}
	v := keyView{Key: k, F5: r.URL.Query().Get("f5")}
	v.Console, _ = sshkey.ConsoleCommand(k.Line)
	v.Bigips, _, _ = s.f5s()
	if v.F5 != "" {
		if f, _, err := s.f5(v.F5); err == nil {
			v.CLI = s.authorizeCommand(f.Name, k.Name)
		}
	} else if len(v.Bigips) > 0 {
		var names []string
		for _, b := range v.Bigips {
			names = append(names, b.Name)
		}
		v.CLI = s.authorizeCommand(names[0], k.Name)
	}
	s.render(w, "ssh-key", http.StatusOK, s.pageFor(ss, "Put the key on a BIG-IP", v))
}

// postSSHUse proposes the configuration change that makes a BIG-IP use a key: it goes through the same
// validate, diff and confirm as every other edit.
func (s *Server) postSSHUse(w http.ResponseWriter, r *http.Request, ss *session) {
	k, err := sshkey.Load(s.keyDir(), r.PostForm.Get("key"))
	if err != nil {
		s.refuse(w, ss, http.StatusBadRequest, "Choose one of the keys.")
		return
	}
	f, cur, err := s.f5(r.PostForm.Get("f5"))
	if err != nil {
		s.refuse(w, ss, http.StatusBadRequest, err.Error())
		return
	}
	d := conf.Parse(cur)
	done := false
	for _, sec := range d.Sections() {
		if sec.Name != "f5:"+f.Name {
			continue
		}
		for _, st := range sec.Settings {
			if st.Key == "ssh_key" {
				done = d.SetLine(st.Line, "ssh_key", k.Path) == nil
			}
		}
	}
	if !done {
		if err := d.Add("f5:"+f.Name, "ssh_key", k.Path); err != nil {
			s.refuse(w, ss, http.StatusBadRequest, err.Error())
			return
		}
	}
	s.review(w, r, ss, cur, d.String(), "use key "+k.Name+" for "+f.Name)
}

type hostKeyView struct {
	F5          conf.F5
	Presented   string
	Type        string
	State       string // pinned | unknown | changed
	KnownHosts  string
	Err         string
	Matched     bool
	JustPinned  bool
	Mismatch    bool
	ConsoleHelp string
}

func (s *Server) scan(ctx context.Context, f conf.F5) (sshkey.Target, *hostKeyView, error) {
	t, err := s.target(f)
	if err != nil {
		return t, nil, err
	}
	key, err := sshkey.ScanHostKey(ctx, f.Host, f.Port, t.KnownHosts, 15*time.Second)
	if err != nil {
		return t, nil, fmt.Errorf("cannot reach %s:%d: %v", f.Host, f.Port, err)
	}
	st, err := sshkey.Known(t.KnownHosts, f.Host, f.Port, key)
	if err != nil {
		return t, nil, err
	}
	return t, &hostKeyView{F5: f, Presented: sshkey.Fingerprint(key), Type: key.Type(), State: st, KnownHosts: t.KnownHosts,
		ConsoleHelp: "for f in /config/ssh/ssh_host_*_key.pub /etc/ssh/ssh_host_*_key.pub; do [ -f $f ] && ssh-keygen -lf $f; done"}, nil
}

func (s *Server) postSSHHostKey(w http.ResponseWriter, r *http.Request, ss *session) {
	f, _, err := s.f5(r.PostForm.Get("f5"))
	if err != nil {
		s.refuse(w, ss, http.StatusBadRequest, err.Error())
		return
	}
	_, v, err := s.scan(r.Context(), *f)
	if err != nil {
		s.refuse(w, ss, http.StatusBadGateway, err.Error())
		return
	}
	s.render(w, "ssh-hostkey", http.StatusOK, s.pageFor(ss, "Check the host key", v))
}

// postSSHPin pins the host key only when you give the fingerprint the BIG-IP's own console shows, and it
// is the one the BIG-IP presents right now. Nothing is trusted on a click alone.
func (s *Server) postSSHPin(w http.ResponseWriter, r *http.Request, ss *session) {
	f, _, err := s.f5(r.PostForm.Get("f5"))
	if err != nil {
		s.refuse(w, ss, http.StatusBadRequest, err.Error())
		return
	}
	t, v, err := s.scan(r.Context(), *f)
	if err != nil {
		s.refuse(w, ss, http.StatusBadGateway, err.Error())
		return
	}
	answer := r.PostForm.Get("fingerprint")
	switch {
	case v.State == "changed":
		v.Err = "A different host key is pinned for this BIG-IP. If it was reinstalled, remove the old line from known_hosts at the console first; this page will not replace it."
	case v.State == "pinned":
		v.Matched = true
	case !strings.Contains(answer, v.Presented):
		v.Mismatch = true
		s.audit.log("ssh.pin.mismatch", ss.User, clientAddr(r), f.Name+" presented "+v.Presented)
	default:
		key, err := sshkey.ScanHostKey(r.Context(), f.Host, f.Port, t.KnownHosts, 15*time.Second)
		if err != nil || sshkey.Fingerprint(key) != v.Presented {
			v.Err = "The BIG-IP presented a different key the second time: not pinned."
			break
		}
		if err := sshkey.Pin(t.KnownHosts, f.Host, f.Port, key); err != nil {
			v.Err = err.Error()
			break
		}
		v.State, v.Matched, v.JustPinned = "pinned", true, true
		s.audit.log("ssh.pinned", ss.User, clientAddr(r), f.Name+" "+v.Presented)
	}
	st := http.StatusOK
	if v.Mismatch || v.Err != "" {
		st = http.StatusUnprocessableEntity
	}
	s.render(w, "ssh-hostkey", st, s.pageFor(ss, "Check the host key", v))
}

type testView struct {
	F5      conf.F5
	Report  *sshkey.Report
	Err     string
	Missing []missingPeer
}

func (s *Server) postSSHTest(w http.ResponseWriter, r *http.Request, ss *session) {
	f, _, err := s.f5(r.PostForm.Get("f5"))
	if err != nil {
		s.refuse(w, ss, http.StatusBadRequest, err.Error())
		return
	}
	v := testView{F5: *f}
	switch {
	case f.SSHKey == "":
		v.Err = "This BIG-IP has no ssh_key in the configuration, so the tool would use the service account's default keys. Choose a key for it first."
	default:
		t, err := s.target(*f)
		if err != nil {
			v.Err = err.Error()
			break
		}
		v.Report = sshkey.TestLogin(r.Context(), t, f.SSHKey)
		s.audit.log("ssh.test", ss.User, clientAddr(r), fmt.Sprintf("%s login=%v", f.Name, v.Report.Login))
		s.learnHA(f.Host, v.Report)
		if f5s, _, err := s.f5s(); err == nil {
			_, all := haPairs(f5s, s.loadHA())
			for _, m := range all {
				if m.Unit == f.Name {
					v.Missing = append(v.Missing, m)
				}
			}
		}
	}
	s.render(w, "ssh-test", http.StatusOK, s.pageFor(ss, "Test the login", v))
}

// resolveExisting resolves links in the longest part of a path that exists and appends the rest, so a folder
// that is not there yet is still judged by where its existing parent really is.
func resolveExisting(p string) (string, error) {
	p = filepath.Clean(p)
	var rest []string
	for {
		if r, err := filepath.EvalSymlinks(p); err == nil {
			for i := len(rest) - 1; i >= 0; i-- {
				r = filepath.Join(r, rest[i])
			}
			return r, nil
		}
		if _, err := os.Lstat(p); err == nil {
			return "", errors.New("cannot resolve " + p) // it exists but cannot be resolved: refuse
		}
		parent := filepath.Dir(p)
		if parent == p {
			return "", errors.New("cannot resolve " + p)
		}
		rest = append(rest, filepath.Base(p))
		p = parent
	}
}
