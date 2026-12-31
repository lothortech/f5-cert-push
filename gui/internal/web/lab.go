package web

import (
	"archive/zip"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/lothortech/f5-cert-push/gui/internal/conf"
	"github.com/lothortech/f5-cert-push/gui/internal/runner"
)

// The training lab: lab/build-lab.sh builds it on a BIG-IP pair, lab/remove-lab.sh resets or removes it.
// The pages are off unless the manager turns them on in Settings, and only the manager and admins see them.
// The lab is built with the BIG-IPs of the configuration as they are: their pinned host keys and the key
// the tool already uses, so nothing is asked for and no other key is authorised.

// labState is what this interface remembers about the lab it built.
type labState struct {
	Active  string    `json:"active"`
	Standby string    `json:"standby,omitempty"`
	By      string    `json:"by"`
	Started time.Time `json:"started"`
	Built   bool      `json:"built"`              // the build finished cleanly
	LastJob string    `json:"last_job,omitempty"` // the newest lab job, for a link while it is kept
}

var labMu sync.Mutex // one lab request at a time: the state file and the folder are checked, then changed

func (s *Server) labDir() string       { return filepath.Join(s.DataDir, "lab") }
func (s *Server) labStatePath() string { return filepath.Join(s.DataDir, "lab-state.json") }

func (s *Server) loadLabState() *labState {
	b, err := os.ReadFile(s.labStatePath())
	if err != nil {
		return nil
	}
	var st labState
	if json.Unmarshal(b, &st) != nil || st.Active == "" {
		return nil
	}
	return &st
}

func (s *Server) saveLabState(st *labState) error {
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	tmp := s.labStatePath() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.labStatePath())
}

func (s *Server) updateLabState(f func(st *labState)) {
	labMu.Lock()
	defer labMu.Unlock()
	if st := s.loadLabState(); st != nil {
		f(st)
		s.saveLabState(st)
	}
}

// isLabFolder is remove-lab.sh's own test: build-lab.sh made it (lab-info.txt, or the lab CA of a build
// that stopped).
func isLabFolder(d string) bool {
	for _, f := range []string{"lab-info.txt", filepath.Join("pki", "ca.cnf")} {
		if fi, err := os.Lstat(filepath.Join(d, f)); err == nil && fi.Mode().IsRegular() {
			return true
		}
	}
	return false
}

func (s *Server) labExists() bool {
	_, err := os.Lstat(s.labDir())
	return err == nil
}

// needLab refuses the lab pages while they are turned off.
func (s *Server) needLab(h ctxHandler) ctxHandler {
	return func(w http.ResponseWriter, r *http.Request, ss *session) {
		if !s.acc.labOn() {
			p := s.pageFor(ss, "Not found", nil)
			p.Error = "The lab pages are turned off. The manager can turn them on in Settings."
			s.render(w, "error", http.StatusNotFound, p)
			return
		}
		h(w, r, ss)
	}
}

// labTarget is how the lab scripts reach the BIG-IP named active and, if given, the other unit: from the
// configuration. Both units must be reached the same way (one port, account, key and known_hosts file).
func (s *Server) labTarget(active, standby string) (runner.LabTarget, error) {
	f, _, err := s.f5(active)
	if err != nil {
		return runner.LabTarget{}, errors.New("there is no BIG-IP named " + active + " in the configuration")
	}
	if f.Host == "" || f.SSHKey == "" {
		return runner.LabTarget{}, errors.New(active + " has no host or no ssh_key in the configuration: set it up on the SSH keys page first")
	}
	if f.User != "root" {
		return runner.LabTarget{}, errors.New("the lab needs root on the BIG-IP (tmsh and the file store), but " + active + " logs in as " + f.User)
	}
	kh, err := s.knownHostsFor(*f)
	if err != nil {
		return runner.LabTarget{}, err
	}
	t := runner.LabTarget{Host: f.Host, Port: f.Port, User: f.User, Key: f.SSHKey, KnownHosts: kh}
	if standby != "" {
		if standby == active {
			return runner.LabTarget{}, errors.New("the standby unit must be another BIG-IP than the active one")
		}
		g, _, err := s.f5(standby)
		if err != nil {
			return runner.LabTarget{}, errors.New("there is no BIG-IP named " + standby + " in the configuration")
		}
		gkh, err := s.knownHostsFor(*g)
		if err != nil {
			return runner.LabTarget{}, err
		}
		if g.Host == "" || g.Host == f.Host {
			return runner.LabTarget{}, errors.New(standby + " has no host, or the same one as " + active)
		}
		if g.Port != f.Port || g.User != f.User || g.SSHKey != f.SSHKey || gkh != kh {
			return runner.LabTarget{}, errors.New(active + " and " + standby + " must be reached the same way (port, user, ssh_key and known_hosts file) for the lab")
		}
		t.Peer = g.Host
	}
	return t, nil
}

type labFile struct {
	Path string
	Size int64
}

type labView struct {
	Bigips  []conf.F5
	State   *labState
	Exists  bool
	Found   bool // the lab scripts are there
	Info    string
	VS      []string
	Files   []labFile
	JobLink bool // State.LastJob is still kept
	Err     string
}

var labEnvRx = regexp.MustCompile(`(?m)^VS([123])=([0-9.]{7,15})$`)

func (s *Server) getLab(w http.ResponseWriter, r *http.Request, ss *session) {
	v := labView{State: s.loadLabState(), Exists: s.labExists(), Found: s.Runner.LabAvailable()}
	all, _, err := s.f5s()
	if err != nil {
		v.Err = "The configuration cannot be read: " + err.Error()
	}
	v.Bigips = all
	if v.State != nil && v.State.LastJob != "" {
		_, v.JobLink = s.jobs.get(v.State.LastJob)
	}
	if v.Exists {
		if b, err := readSmall(filepath.Join(s.labDir(), "lab-info.txt"), 16<<10); err == nil {
			v.Info = b
		}
		if b, err := readSmall(filepath.Join(s.labDir(), "lab-env.sh"), 16<<10); err == nil {
			for _, m := range labEnvRx.FindAllStringSubmatch(b, -1) {
				v.VS = append(v.VS, "lab-vs"+m[1]+" "+m[2]+":443")
			}
		}
		v.Files = s.labFiles()
	}
	s.render(w, "lab", http.StatusOK, s.pageFor(ss, "Lab", v))
}

// getLabGuide is docs/LAB-WEB.md, turned into a template by tools/build-html.py.
func (s *Server) getLabGuide(w http.ResponseWriter, r *http.Request, ss *session) {
	s.render(w, "lab-guide", http.StatusOK, s.pageFor(ss, "Lab guide", nil))
}

func readSmall(p string, max int64) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, max))
	return string(b), err
}

// labFiles lists the trainee's certificate files (received/), plain files only, read through an os.Root so
// that nothing outside the folder is reached.
func (s *Server) labFiles() []labFile {
	root, err := os.OpenRoot(filepath.Join(s.labDir(), "received"))
	if err != nil {
		return nil
	}
	defer root.Close()
	var out []labFile
	fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || len(out) >= 100 {
			return fs.SkipDir
		}
		if d.Type().IsRegular() {
			if fi, err := d.Info(); err == nil {
				out = append(out, labFile{Path: p, Size: fi.Size()})
			}
		}
		return nil
	})
	return out
}

var labPathRx = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}(/[A-Za-z0-9][A-Za-z0-9._-]{0,99}){0,3}$`)

// getLabFile sends one file of received/ as a download.
func (s *Server) getLabFile(w http.ResponseWriter, r *http.Request, ss *session) {
	p := r.URL.Query().Get("f")
	if !labPathRx.MatchString(p) || strings.Contains(p, "..") || path.Clean(p) != p {
		http.Error(w, "no such file", http.StatusNotFound)
		return
	}
	root, err := os.OpenRoot(filepath.Join(s.labDir(), "received"))
	if err != nil {
		http.Error(w, "no such file", http.StatusNotFound)
		return
	}
	defer root.Close()
	fi, err := root.Lstat(p)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > 1<<20 {
		http.Error(w, "no such file", http.StatusNotFound)
		return
	}
	f, err := root.Open(p)
	if err != nil {
		http.Error(w, "no such file", http.StatusNotFound)
		return
	}
	defer f.Close()
	s.audit.log("lab.download", ss.User, clientAddr(r), p)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+path.Base(p)+`"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	io.Copy(w, io.LimitReader(f, 1<<20))
}

// getLabZip sends all of received/ as one zip file.
func (s *Server) getLabZip(w http.ResponseWriter, r *http.Request, ss *session) {
	root, err := os.OpenRoot(filepath.Join(s.labDir(), "received"))
	if err != nil {
		http.Error(w, "there is no lab", http.StatusNotFound)
		return
	}
	defer root.Close()
	s.audit.log("lab.download", ss.User, clientAddr(r), "received.zip")
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", `attachment; filename="lab-received.zip"`)
	zw := zip.NewWriter(w)
	n := 0
	fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || n >= 100 {
			return fs.SkipDir
		}
		if !d.Type().IsRegular() {
			return nil
		}
		f, err := root.Open(p)
		if err != nil {
			return nil
		}
		defer f.Close()
		if zf, err := zw.Create("received/" + p); err == nil {
			io.Copy(zf, io.LimitReader(f, 1<<20))
			n++
		}
		return nil
	})
	zw.Close()
}

func parseVSIPs(v string) ([]string, error) {
	var out []string
	for _, f := range strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\r' || r == '\t' }) {
		a, err := netip.ParseAddr(f)
		if err != nil || !a.Is4() {
			return nil, errors.New(f + " is not an IPv4 address")
		}
		out = append(out, a.String())
	}
	if len(out) != 0 && len(out) != 3 {
		return nil, errors.New("give three addresses for the virtual servers, or none to let the build choose")
	}
	return out, nil
}

// labConfirmed checks the typed confirmation: the name of the BIG-IP the lab is (or goes) on.
func labConfirmed(r *http.Request, active string) bool {
	return active != "" && strings.TrimSpace(r.PostForm.Get("confirm")) == active
}

func (s *Server) postLabBuild(w http.ResponseWriter, r *http.Request, ss *session) {
	labMu.Lock()
	defer labMu.Unlock()
	f := r.PostForm
	active, standby := f.Get("bigip"), f.Get("standby")
	addr := clientAddr(r)
	refuse := func(msg string) {
		s.audit.log("lab.refused", ss.User, addr, "build: "+msg)
		s.refuse(w, ss, http.StatusBadRequest, msg)
	}
	if st := s.loadLabState(); st != nil {
		refuse("A lab is already recorded on " + labWhere(runner.Params{"bigip": st.Active, "standby": st.Standby}) + ". Reset it, or remove it before building another.")
		return
	}
	if s.labExists() {
		refuse("A lab folder (" + s.labDir() + ") is already there. Remove the lab first.")
		return
	}
	if !labConfirmed(r, active) {
		refuse("To confirm, type the name of the active BIG-IP (" + active + ") exactly.")
		return
	}
	ips, err := parseVSIPs(f.Get("vs_ips"))
	if err != nil {
		refuse(err.Error())
		return
	}
	t, err := s.labTarget(active, standby)
	if err != nil {
		refuse(err.Error())
		return
	}
	t.Out, t.VSIPs = s.labDir(), ips
	st := &labState{Active: active, Standby: standby, By: ss.User, Started: s.now().UTC()}
	if err := s.saveLabState(st); err != nil {
		refuse("The lab's state cannot be saved: " + err.Error())
		return
	}
	p := runner.Params{"bigip": active, "standby": standby}
	j, err := s.startLabJob(ss.User, runner.LabBuild, p, t, func(exit int) {
		s.updateLabState(func(st *labState) { st.Built = exit == 0 })
	})
	if err != nil {
		os.Remove(s.labStatePath())
		s.failStart(w, r, ss, "lab-build", err)
		return
	}
	st.LastJob = j.ID
	s.saveLabState(st)
	s.audit.log("lab.build", ss.User, addr, paramText(p))
	http.Redirect(w, r, "/jobs/"+j.ID, http.StatusSeeOther)
}

func (s *Server) postLabReset(w http.ResponseWriter, r *http.Request, ss *session) {
	labMu.Lock()
	defer labMu.Unlock()
	addr := clientAddr(r)
	st := s.loadLabState()
	refuse := func(msg string) {
		s.audit.log("lab.refused", ss.User, addr, "reset: "+msg)
		s.refuse(w, ss, http.StatusBadRequest, msg)
	}
	if st == nil || !st.Built {
		refuse("There is no finished lab to reset. Build one first (or remove what a stopped build left).")
		return
	}
	if !labConfirmed(r, st.Active) {
		refuse("To confirm, type the name of the active BIG-IP (" + st.Active + ") exactly.")
		return
	}
	t, err := s.labTarget(st.Active, st.Standby)
	if err != nil {
		refuse(err.Error())
		return
	}
	p := runner.Params{"bigip": st.Active, "standby": st.Standby}
	j, err := s.startLabJob(ss.User, runner.LabReset, p, t, nil)
	if err != nil {
		s.failStart(w, r, ss, "lab-reset", err)
		return
	}
	st.LastJob = j.ID
	s.saveLabState(st)
	s.audit.log("lab.reset", ss.User, addr, paramText(p))
	http.Redirect(w, r, "/jobs/"+j.ID, http.StatusSeeOther)
}

func (s *Server) postLabRemove(w http.ResponseWriter, r *http.Request, ss *session) {
	labMu.Lock()
	defer labMu.Unlock()
	addr := clientAddr(r)
	refuse := func(msg string) {
		s.audit.log("lab.refused", ss.User, addr, "remove: "+msg)
		s.refuse(w, ss, http.StatusBadRequest, msg)
	}
	// the lab this interface built is removed where it was built; otherwise from the BIG-IPs chosen
	active, standby := r.PostForm.Get("bigip"), r.PostForm.Get("standby")
	st := s.loadLabState()
	if st != nil {
		active, standby = st.Active, st.Standby
	}
	if !labConfirmed(r, active) {
		refuse("To confirm, type the name of the active BIG-IP (" + active + ") exactly.")
		return
	}
	t, err := s.labTarget(active, standby)
	if err != nil {
		refuse(err.Error())
		return
	}
	if s.labExists() {
		d := s.labDir()
		if isLabFolder(d) {
			t.Out = d
		} else if err := os.Remove(d); err != nil { // only an empty folder goes; anything else is looked at by a person
			refuse(d + " is not a lab folder build-lab.sh finished making, and it is not empty: look at it, and delete it yourself.")
			return
		}
	}
	p := runner.Params{"bigip": active, "standby": standby}
	j, err := s.startLabJob(ss.User, runner.LabRemove, p, t, func(exit int) {
		if exit == 0 {
			labMu.Lock()
			os.Remove(s.labStatePath())
			labMu.Unlock()
		}
	})
	if err != nil {
		s.failStart(w, r, ss, "lab-remove", err)
		return
	}
	if st != nil {
		st.LastJob = j.ID
		s.saveLabState(st)
	}
	s.audit.log("lab.remove", ss.User, addr, paramText(p))
	http.Redirect(w, r, "/jobs/"+j.ID, http.StatusSeeOther)
}
