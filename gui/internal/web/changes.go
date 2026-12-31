package web

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/lothortech/f5-cert-push/gui/internal/runner"
)

// loadList reads the tool's configuration through --list --json.
func (s *Server) loadList(ctx context.Context) (*Envelope, error) {
	res, err := s.Runner.Run(ctx, "list", nil, nil)
	if err != nil {
		return nil, err
	}
	var env Envelope
	if jsonUnmarshal(res.Stdout, &env) != nil || env.Schema != 1 {
		return nil, errors.New("the tool gave no usable answer: " + trimText(res.Stderr, 400))
	}
	if env.ExitCode != 0 {
		return nil, errors.New("the configuration has problems: " + joinMax(env.Errors, 5))
	}
	return &env, nil
}

func (e *Envelope) anyEnabled() bool {
	for _, d := range e.Deploys {
		if d.Enabled {
			return true
		}
	}
	return false
}

func (e *Envelope) deploy(name string) *Deploy {
	for i := range e.Deploys {
		if e.Deploys[i].Name == name {
			return &e.Deploys[i]
		}
	}
	return nil
}

func (e *Envelope) bigip(name string) *Bigip {
	for i := range e.AllBigips {
		if e.AllBigips[i].Name == name {
			return &e.AllBigips[i]
		}
	}
	return nil
}

func (s *Server) refuse(w http.ResponseWriter, ss *session, status int, msg string) {
	p := s.pageFor(ss, "Not started", nil)
	p.Error = msg
	s.render(w, "error", status, p)
}

// failStart reports a refused start (a busy BIG-IP lock, a bad value) on a page of its own.
func (s *Server) failStart(w http.ResponseWriter, r *http.Request, ss *session, what string, err error) {
	msg, status := "The request was refused.", http.StatusBadRequest
	if errors.Is(err, runner.ErrBusy) {
		msg, status = "Another run is in progress. Changes run one at a time, and not while a check or discovery is reading the BIG-IPs. Wait for it to finish.", http.StatusConflict
	}
	s.audit.log("job.refused", ss.User, clientAddr(r), what+": "+err.Error())
	s.refuse(w, ss, status, msg)
}

// ---- Deploy: a dry run, then a confirm, then the run ----

func (s *Server) getDeploy(w http.ResponseWriter, r *http.Request, ss *session) {
	d := struct {
		Deploys []Deploy
		Half    map[string][]string // the units of an HA pair a deployment leaves out
		Err     string
	}{}
	env, err := s.loadList(r.Context())
	if err != nil {
		d.Err = err.Error()
	} else {
		for _, x := range env.Deploys {
			if x.Enabled {
				d.Deploys = append(d.Deploys, x)
			}
		}
		if f5s, _, err := s.f5s(); err == nil {
			pairs, _ := haPairs(f5s, s.loadHA())
			d.Half = halfPairs(d.Deploys, pairs)
		}
	}
	s.render(w, "deploy", http.StatusOK, s.pageFor(ss, "Deploy", d))
}

func (s *Server) postDeploy(w http.ResponseWriter, r *http.Request, ss *session) {
	dep := r.PostForm.Get("dep")
	env, err := s.loadList(r.Context())
	if err != nil {
		s.refuse(w, ss, http.StatusInternalServerError, err.Error())
		return
	}
	if d := env.deploy(dep); d == nil || !d.Enabled {
		s.refuse(w, ss, http.StatusBadRequest, "No such enabled deployment.")
		return
	}
	pl := &plan{ID: randToken()[:20], User: ss.User, Action: "deploy", Params: runner.Params{"dep": dep},
		Summary: "Deploy " + dep + " to its BIG-IPs"}
	s.plans.add(pl, s.now())
	j, err := s.startJob(ss.User, "dryrun", runner.Params{"dep": dep}, pl.ID)
	if err != nil {
		s.plans.drop(pl.ID)
		s.failStart(w, r, ss, "dryrun "+dep, err)
		return
	}
	s.audit.log("plan", ss.User, clientAddr(r), "deploy "+dep)
	http.Redirect(w, r, "/jobs/"+j.ID, http.StatusSeeOther)
}

// ---- Rename a profile ----

func (s *Server) getRename(w http.ResponseWriter, r *http.Request, ss *session) {
	d := struct {
		Bigips []Bigip
		Err    string
	}{}
	env, err := s.loadList(r.Context())
	if err != nil {
		d.Err = err.Error()
	} else {
		d.Bigips = env.AllBigips
	}
	s.render(w, "rename", http.StatusOK, s.pageFor(ss, "Rename a profile", d))
}

func (s *Server) postRename(w http.ResponseWriter, r *http.Request, ss *session) {
	p := runner.Params{"bigip": r.PostForm.Get("bigip"), "from": r.PostForm.Get("from"), "to": r.PostForm.Get("to")}
	if !runner.ValidName(p["bigip"]) || !runner.ValidProfile(p["from"]) || !runner.ValidProfile(p["to"]) || p["from"] == p["to"] {
		s.refuse(w, ss, http.StatusBadRequest, "Give a BIG-IP and two different profile names (letters, digits, . _ - ; optionally /Partition/NAME).")
		return
	}
	env, err := s.loadList(r.Context())
	if err != nil {
		s.refuse(w, ss, http.StatusInternalServerError, err.Error())
		return
	}
	if env.bigip(p["bigip"]) == nil {
		s.refuse(w, ss, http.StatusBadRequest, "No such BIG-IP in the configuration.")
		return
	}
	pl := &plan{ID: randToken()[:20], User: ss.User, Action: "rename", Params: p,
		Summary: fmt.Sprintf("Rename profile %s to %s on %s and move its virtual servers", p["from"], p["to"], p["bigip"])}
	s.plans.add(pl, s.now())
	j, err := s.startJob(ss.User, "rename-dry", p, pl.ID)
	if err != nil {
		s.plans.drop(pl.ID)
		s.failStart(w, r, ss, "rename-dry", err)
		return
	}
	s.audit.log("plan", ss.User, clientAddr(r), "rename "+paramText(p))
	http.Redirect(w, r, "/jobs/"+j.ID, http.StatusSeeOther)
}

// ---- Backups and rollback ----

func (s *Server) getBackups(w http.ResponseWriter, r *http.Request, ss *session) {
	d := struct {
		Deploys []Deploy
		Err     string
	}{}
	env, err := s.loadList(r.Context())
	if err != nil {
		d.Err = err.Error()
	} else {
		d.Deploys = env.Deploys
	}
	s.render(w, "backups", http.StatusOK, s.pageFor(ss, "Backups and rollback", d))
}

func (s *Server) postBackups(w http.ResponseWriter, r *http.Request, ss *session) {
	p := runner.Params{"dep": r.PostForm.Get("dep")}
	j, err := s.startJob(ss.User, "backups", p, "")
	if err != nil {
		s.failStart(w, r, ss, "backups", err)
		return
	}
	http.Redirect(w, r, "/jobs/"+j.ID, http.StatusSeeOther)
}

// postRollback is the first half of a rollback: it shows what would be restored and asks for the confirm.
func (s *Server) postRollback(w http.ResponseWriter, r *http.Request, ss *session) {
	p := runner.Params{"dep": r.PostForm.Get("dep"), "bigip": r.PostForm.Get("bigip"), "set": r.PostForm.Get("set")}
	if !runner.ValidName(p["dep"]) || !runner.ValidName(p["bigip"]) || !runner.ValidSet(p["set"]) {
		s.refuse(w, ss, http.StatusBadRequest, "Choose a backup set from the list.")
		return
	}
	pl := &plan{ID: randToken()[:20], User: ss.User, Action: "rollback", Params: p, Ready: true,
		Summary: fmt.Sprintf("Roll %s on %s back to backup set %s", p["dep"], p["bigip"], p["set"])}
	s.plans.add(pl, s.now())
	s.audit.log("plan", ss.User, clientAddr(r), "rollback "+paramText(p))
	s.render(w, "confirm", http.StatusOK, s.pageFor(ss, "Confirm rollback", pl))
}

// ---- Confirm: the second half of every change ----

func (s *Server) postConfirm(w http.ResponseWriter, r *http.Request, ss *session) {
	pl, err := s.plans.take(r.PostForm.Get("plan"), ss.User, s.now())
	if err != nil {
		s.audit.log("confirm.refused", ss.User, clientAddr(r), err.Error())
		s.refuse(w, ss, http.StatusConflict, err.Error())
		return
	}
	s.audit.log("confirm", ss.User, clientAddr(r), pl.Action+" "+paramText(pl.Params)+" "+pl.Name)
	if pl.Action == "confsave" {
		if !ss.Role.CanEditConfig() {
			s.refuse(w, ss, http.StatusForbidden, "Only the manager and admins can save the configuration.")
			return
		}
		s.confirmConfig(w, r, ss, pl)
		return
	}
	if pl.Action == "sortwrite" {
		s.confirmUpload(w, r, ss, pl)
		return
	}
	j, err := s.startJob(ss.User, pl.Action, pl.Params, "")
	if err != nil {
		s.failStart(w, r, ss, pl.Action, err)
		return
	}
	http.Redirect(w, r, "/jobs/"+j.ID, http.StatusSeeOther)
}

// ---- Certificate upload ----

const (
	maxUploadFiles = 10
	maxUploadFile  = 1 << 20
)

type certRow struct {
	Name string
	Dest string // where an upload would go; empty when it cannot go anywhere
	Why  string // the reason, when it cannot
	Warn string // a place this service cannot write
}

// notWritable says why files cannot be written to dir, or "": the nearest folder that exists must be writable by
// this service (its account's rights, and the service's own write list).
func (s *Server) notWritable(dir string) string {
	p := dir
	for {
		if _, err := os.Stat(p); err == nil || filepath.Dir(p) == p {
			break
		}
		p = filepath.Dir(p)
	}
	if canWriteDir(p) {
		return ""
	}
	return "this service cannot write to " + p + ". Point the certificate at a folder in " + s.certDir() + " (Configuration page)."
}

// uploadDest decides where an upload for certificate name may go. The place is never taken from the
// browser: it is the folder the configuration already uses for that certificate, and only when its
// files are the ones the sort helper writes (cert.pem, chain.pem, privkey.pem in one folder).
func uploadDest(c CertFiles) (string, string) {
	switch {
	case c.LEDir != "":
		return "", "its files are managed by Let's Encrypt (le_dir)"
	case c.Fullchain != "":
		return "", "it uses a fullchain file"
	case c.Cert == "" || c.Key == "":
		return "", "its certificate or key path is not set"
	}
	dir := filepath.Dir(c.Cert)
	switch {
	case !filepath.IsAbs(c.Cert) || filepath.Clean(c.Cert) != c.Cert:
		return "", "its certificate path is not a plain absolute path"
	case c.Cert != filepath.Join(dir, "cert.pem") || c.Key != filepath.Join(dir, "privkey.pem") ||
		(c.Chain != "" && c.Chain != filepath.Join(dir, "chain.pem")):
		return "", "its files are not named cert.pem, privkey.pem and chain.pem in one folder"
	case strings.HasPrefix(filepath.Base(dir), "-"):
		return "", "its folder name starts with a dash"
	}
	return dir, ""
}

func (s *Server) getCerts(w http.ResponseWriter, r *http.Request, ss *session) {
	d := struct {
		Rows []certRow
		Err  string
		Sort bool
	}{Sort: s.Runner.SortScript != ""}
	env, err := s.loadList(r.Context())
	if err != nil {
		d.Err = err.Error()
	} else {
		for _, c := range env.CertFiles {
			dest, why := uploadDest(c)
			row := certRow{Name: c.Name, Dest: dest, Why: why}
			if dest != "" {
				row.Warn = s.notWritable(dest)
			}
			d.Rows = append(d.Rows, row)
		}
	}
	s.render(w, "certs", http.StatusOK, s.pageFor(ss, "Certificates", d))
}

// postCerts takes the uploaded files, shows what the sort helper finds in them, and asks for the confirm.
func (s *Server) postCerts(w http.ResponseWriter, r *http.Request, ss *session) {
	name := r.PostForm.Get("name")
	if !runner.ValidName(name) {
		s.refuse(w, ss, http.StatusBadRequest, "Choose a certificate.")
		return
	}
	env, err := s.loadList(r.Context())
	if err != nil {
		s.refuse(w, ss, http.StatusInternalServerError, err.Error())
		return
	}
	var dest string
	found := false
	for _, c := range env.CertFiles {
		if c.Name == name {
			found = true
			var why string
			if dest, why = uploadDest(c); dest == "" {
				s.refuse(w, ss, http.StatusBadRequest, "Files cannot be uploaded for "+name+": "+why+".")
				return
			}
			if why := s.notWritable(dest); why != "" {
				s.refuse(w, ss, http.StatusBadRequest, "Files cannot be uploaded for "+name+": "+why)
				return
			}
		}
	}
	if !found {
		s.refuse(w, ss, http.StatusBadRequest, "No such certificate in the configuration.")
		return
	}
	var heads = r.MultipartForm.File["files"]
	if len(heads) == 0 || len(heads) > maxUploadFiles {
		s.refuse(w, ss, http.StatusBadRequest, fmt.Sprintf("Choose between 1 and %d files.", maxUploadFiles))
		return
	}
	scratch := filepath.Join(s.DataDir, "tmp")
	if err := os.MkdirAll(scratch, 0o700); err != nil {
		s.refuse(w, ss, http.StatusInternalServerError, "The scratch folder cannot be made.")
		return
	}
	tmp, err := os.MkdirTemp(scratch, "up-")
	if err != nil {
		s.refuse(w, ss, http.StatusInternalServerError, "The scratch folder cannot be made.")
		return
	}
	keep := false
	defer func() {
		if !keep {
			os.RemoveAll(tmp)
		}
	}()
	var files []string
	for i, h := range heads {
		f, err := h.Open()
		if err != nil {
			s.refuse(w, ss, http.StatusBadRequest, "A file could not be read.")
			return
		}
		data, err := io.ReadAll(io.LimitReader(f, maxUploadFile+1))
		f.Close()
		if err != nil || len(data) > maxUploadFile || len(data) == 0 {
			s.refuse(w, ss, http.StatusBadRequest, "Each file must be between 1 byte and 1 MB.")
			return
		}
		// the stored name is ours: nothing from the browser reaches the file system or a command line
		p := filepath.Join(tmp, fmt.Sprintf("f%d", i+1))
		if err := os.WriteFile(p, data, 0o600); err != nil {
			s.refuse(w, ss, http.StatusInternalServerError, "A file could not be saved.")
			return
		}
		files = append(files, p)
	}
	out, rc, err := s.Runner.Sort(r.Context(), name, dest, filepath.Join(s.DataDir, "previous"), files, false)
	if err != nil {
		s.refuse(w, ss, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit.log("upload.analyzed", ss.User, clientAddr(r), fmt.Sprintf("%s: %d files, sort exit %d", name, len(files), rc))
	d := struct {
		Name, Dest, Output string
		OK                 bool
		Plan               *plan
	}{Name: name, Dest: dest, Output: trimText(out, 20000), OK: rc == 0}
	if rc == 0 {
		pl := &plan{ID: randToken()[:20], User: ss.User, Action: "sortwrite", Ready: true, Name: name, Dest: dest, Tmp: tmp, Files: files,
			Summary: "Write cert.pem, chain.pem and privkey.pem for " + name + " into " + dest}
		s.plans.add(pl, s.now())
		keep = true
		d.Plan = pl
	}
	s.render(w, "certs-review", http.StatusOK, s.pageFor(ss, "Uploaded files", d))
}

func (s *Server) confirmUpload(w http.ResponseWriter, r *http.Request, ss *session, pl plan) {
	defer s.plans.drop(pl.ID)
	if err := os.MkdirAll(filepath.Join(s.DataDir, "previous"), 0o700); err != nil {
		s.refuse(w, ss, http.StatusInternalServerError, "The folder for the replaced files cannot be made.")
		return
	}
	out, rc, err := s.Runner.Sort(r.Context(), pl.Name, pl.Dest, filepath.Join(s.DataDir, "previous"), pl.Files, true)
	if err != nil {
		s.refuse(w, ss, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit.log("upload.written", ss.User, clientAddr(r), fmt.Sprintf("%s -> %s, sort exit %d", pl.Name, pl.Dest, rc))
	d := struct {
		Name, Dest, Output string
		OK                 bool
	}{pl.Name, pl.Dest, trimText(out, 20000), rc == 0}
	s.render(w, "certs-done", http.StatusOK, s.pageFor(ss, "Certificate files written", d))
}
