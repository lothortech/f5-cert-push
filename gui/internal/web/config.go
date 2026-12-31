package web

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/lothortech/f5-cert-push/gui/internal/conf"
	"github.com/lothortech/f5-cert-push/gui/internal/runner"
)

// editSession is how long a person's later saves count as the same editing session: they do not push the
// version from before the session out of .bak.1.
const editSession = 10 * time.Minute

type confState struct {
	User string    `json:"user"`
	At   time.Time `json:"at"`
}

func (s *Server) confPath() string  { return s.Runner.Config }
func (s *Server) statePath() string { return filepath.Join(s.DataDir, "confedit.json") }
func (s *Server) bakPath(n int) string {
	return s.confPath() + ".bak." + strconv.Itoa(n)
}

func (s *Server) readConf() (string, os.FileInfo, error) {
	fi, err := os.Stat(s.confPath())
	if err != nil {
		return "", nil, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > maxConfigBody {
		return "", nil, errors.New("the configuration is not a regular file under 512 KB")
	}
	b, err := os.ReadFile(s.confPath())
	return string(b), fi, err
}

// writeFileAtomic writes next to path (same folder, so the rename cannot cross a file system) and renames.
func writeFileAtomic(path string, data []byte, mode os.FileMode, like os.FileInfo) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".new-")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp) // a no-op after the rename
	if err := f.Chmod(mode); err != nil {
		f.Close()
		return err
	}
	if like != nil {
		sameOwner(f, like) // best effort: the tool wants the file owned by its user or root
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// saveConf puts text in place of the configuration. The previous file goes to .bak.1 (and the one before to
// .bak.2) unless this is the same person's save within editSession of their last one. Nothing is changed in
// the configuration's folder until the new file is completely written.
func (s *Server) saveConf(user, text string, now time.Time) (rotated bool, err error) {
	old, fi, err := s.readConf()
	if err != nil {
		return false, err
	}
	if old == text {
		return false, nil
	}
	mode := fi.Mode().Perm()
	var st confState
	if b, err := os.ReadFile(s.statePath()); err == nil {
		json.Unmarshal(b, &st)
	}
	_, e1 := os.Stat(s.bakPath(1))
	sameSession := st.User == user && !st.At.IsZero() && now.Sub(st.At) >= 0 && now.Sub(st.At) < editSession && e1 == nil
	// prove the folder is writable before anything moves
	probe, err := os.CreateTemp(filepath.Dir(s.confPath()), ".f5gui-probe-")
	if err != nil {
		return false, fmt.Errorf("the configuration's folder is not writable by this service (%w). To let this interface keep the configuration, run the installer again on the server with --own-config", err)
	}
	probe.Close()
	os.Remove(probe.Name())
	if !sameSession {
		if b1, err := os.ReadFile(s.bakPath(1)); err == nil {
			if err := writeFileAtomic(s.bakPath(2), b1, mode, fi); err != nil {
				return false, fmt.Errorf("cannot keep the older backup: %w", err)
			}
		}
		if err := writeFileAtomic(s.bakPath(1), []byte(old), mode, fi); err != nil {
			return false, fmt.Errorf("cannot make the backup: %w", err)
		}
		rotated = true
	}
	if err := writeFileAtomic(s.confPath(), []byte(text), mode, fi); err != nil {
		return rotated, err
	}
	sb, _ := json.Marshal(confState{User: user, At: now})
	os.WriteFile(s.statePath(), sb, 0o600)
	return rotated, nil
}

// ---- the review: validate a proposed file, show the diff, hold it as a plan ----

type reviewView struct {
	Same     bool // the proposal is the file as it is
	OK       bool // it may be saved
	Errors   []string
	Warnings []string
	Diff     string
	Plan     *plan
	Text     string // the proposal, so a refused one can be edited again
	Sum      string
	Note     string
}

var tmpNameRx = regexp.MustCompile(`/[A-Za-z0-9._/+@=,:~-]*conf-[A-Za-z0-9]+\.conf`)

// validateText runs the tool's --validate on the text (written to a private temporary file, then deleted).
func (s *Server) validateText(r *http.Request, text string) (*Envelope, string) {
	dir := filepath.Join(s.DataDir, "tmp")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, "The scratch folder cannot be made."
	}
	f, err := os.CreateTemp(dir, "conf-*.conf")
	if err != nil {
		return nil, "The scratch file cannot be made."
	}
	defer os.Remove(f.Name())
	f.Chmod(0o600)
	_, werr := f.WriteString(text)
	f.Close()
	if werr != nil {
		return nil, "The scratch file cannot be written."
	}
	res, err := s.Runner.ValidateFile(r.Context(), f.Name())
	if err != nil {
		return nil, "The tool could not be run: " + err.Error()
	}
	var env Envelope
	if jsonUnmarshal(res.Stdout, &env) != nil || env.Schema != 1 {
		return nil, "The tool gave no usable answer: " + trimText(res.Stderr, 400)
	}
	hide := func(in []string) []string {
		out := make([]string, 0, len(in))
		for _, m := range in {
			out = append(out, tmpNameRx.ReplaceAllString(m, "the proposed file"))
		}
		return out
	}
	env.Errors, env.Warnings = hide(env.Errors), hide(env.Warnings)
	return &env, ""
}

func (s *Server) review(w http.ResponseWriter, r *http.Request, ss *session, cur, text, note string) {
	rv := reviewView{Text: text, Sum: conf.Checksum(cur), Note: note}
	if text == cur {
		rv.Same = true
		s.render(w, "config-review", http.StatusOK, s.pageFor(ss, "Review the change", rv))
		return
	}
	rv.Diff = conf.Diff(cur, text, filepath.Base(s.confPath())+" (now)", filepath.Base(s.confPath())+" (proposed)")
	env, why := s.validateText(r, text)
	switch {
	case env == nil:
		rv.Errors = []string{why}
	default:
		rv.Errors, rv.Warnings = env.Errors, env.Warnings
		// 2 = the file itself is wrong (syntax, unknown setting, a rule broken); 1 = only local certificate
		// files are missing or unusable, which is normal while a certificate is still being set up
		rv.OK = env.ExitCode == 0 || env.ExitCode == 1
		if env.ExitCode == 1 {
			rv.Warnings = append(rv.Errors, rv.Warnings...)
			rv.Errors = nil
		}
	}
	if rv.OK {
		pl := &plan{ID: randToken()[:20], User: ss.User, Action: "confsave", Ready: true, Text: text, Sum: rv.Sum, Note: note,
			Summary: "Save the configuration"}
		s.plans.add(pl, s.now())
		rv.Plan = pl
	}
	s.audit.log("config.proposed", ss.User, clientAddr(r), fmt.Sprintf("ok=%v errors=%d", rv.OK, len(rv.Errors)))
	st := http.StatusOK
	if !rv.OK {
		st = http.StatusUnprocessableEntity
	}
	s.render(w, "config-review", st, s.pageFor(ss, "Review the change", rv))
}

func (s *Server) confirmConfig(w http.ResponseWriter, r *http.Request, ss *session, pl plan) {
	cur, _, err := s.readConf()
	if err != nil {
		s.refuse(w, ss, http.StatusInternalServerError, "The configuration cannot be read: "+err.Error())
		return
	}
	if conf.Checksum(cur) != pl.Sum {
		s.refuse(w, ss, http.StatusConflict, "The configuration changed while you were reviewing. Open it again and redo the edit.")
		return
	}
	rotated, err := s.saveConf(ss.User, pl.Text, s.now())
	if err != nil {
		s.audit.log("config.save.failed", ss.User, clientAddr(r), err.Error())
		s.refuse(w, ss, http.StatusInternalServerError, "Not saved: "+err.Error())
		return
	}
	s.audit.log("config.saved", ss.User, clientAddr(r), fmt.Sprintf("%s -> %s backup=%v %s", pl.Sum[:12], conf.Checksum(pl.Text)[:12], rotated, pl.Note))
	d := struct {
		Rotated        bool
		Errors, Warned []string
		Bad            bool
	}{Rotated: rotated}
	res, err := s.Runner.ValidateFile(r.Context(), s.confPath())
	if err == nil {
		var env Envelope
		if jsonUnmarshal(res.Stdout, &env) == nil && env.Schema == 1 {
			d.Bad = env.ExitCode == 2
			d.Errors, d.Warned = env.Errors, env.Warnings
		}
	}
	s.render(w, "config-saved", http.StatusOK, s.pageFor(ss, "Configuration saved", d))
}

// ---- pages ----

type confSect struct {
	Name     string
	Settings []confSetting
}

type confSetting struct {
	Line  int
	Key   string
	Value string
	Help  string
}

type confView struct {
	Sections []confSect
	Sum      string
	Path     string
	Edit     bool
	Err      string
	Bigips   []string
	Baks     int
	CertDir  string // where certificate files the service can write are kept
}

func (s *Server) getConfig(w http.ResponseWriter, r *http.Request, ss *session) {
	v := confView{Path: s.confPath(), Edit: ss.Role.CanEditConfig(), CertDir: s.certDir()}
	cur, _, err := s.readConf()
	if err != nil {
		v.Err = err.Error()
	} else {
		v.Sum = conf.Checksum(cur)
		for _, sec := range conf.Parse(cur).Sections() {
			cs := confSect{Name: sec.Name}
			for _, st := range sec.Settings {
				cs.Settings = append(cs.Settings, confSetting{Line: st.Line, Key: st.Key, Value: st.Value, Help: confHelp(sec.Name, st.Key)})
			}
			v.Sections = append(v.Sections, cs)
			if strings.HasPrefix(sec.Name, "f5:") {
				v.Bigips = append(v.Bigips, strings.TrimPrefix(sec.Name, "f5:"))
			}
		}
		for n := 1; n <= 2; n++ {
			if _, err := os.Stat(s.bakPath(n)); err == nil {
				v.Baks++
			}
		}
	}
	s.render(w, "config", http.StatusOK, s.pageFor(ss, "Configuration", v))
}

var draftRx = regexp.MustCompile(`^draft-[0-9]{8}T[0-9]{6}Z\.conf$`)

func (s *Server) getConfigRaw(w http.ResponseWriter, r *http.Request, ss *session) {
	cur, _, err := s.readConf()
	if err != nil {
		s.refuse(w, ss, http.StatusInternalServerError, err.Error())
		return
	}
	d := struct{ Text, Sum, Note string }{Text: cur, Sum: conf.Checksum(cur)}
	if name := r.URL.Query().Get("draft"); name != "" {
		if !draftRx.MatchString(name) {
			s.refuse(w, ss, http.StatusBadRequest, "That is not a draft file name.")
			return
		}
		b, err := os.ReadFile(filepath.Join(s.DataDir, "drafts", name))
		if err != nil {
			s.refuse(w, ss, http.StatusNotFound, "There is no such draft. If you just made it, its run page says why nothing was written (for example, every profile on the BIG-IP already has a deployment).")
			return
		}
		d.Text, d.Note = s.draftText(string(b)), "This is a draft made from a BIG-IP. It is not saved anywhere until you review and confirm it."
	}
	s.render(w, "config-raw", http.StatusOK, s.pageFor(ss, "Edit as text", d))
}

// certDir is where the certificates of a configuration kept by this interface go: beside the configuration, a
// folder the service may write.
func (s *Server) certDir() string { return filepath.Join(filepath.Dir(s.confPath()), "certs") }

// draftText is a draft with its certificate folders moved from beside the draft file (this service's data folder,
// which is no place for them) to beside the configuration.
func (s *Server) draftText(t string) string {
	dir := filepath.Join(s.DataDir, "drafts")
	for _, d := range []string{dir, realPath(dir)} {
		t = strings.ReplaceAll(t, d+"/certs/incoming/", s.certDir()+"/")
	}
	return t
}

func realPath(p string) string {
	if r, err := filepath.EvalSymlinks(p); err == nil {
		return r
	}
	return p
}

func cleanText(t string) string {
	t = strings.ReplaceAll(strings.ReplaceAll(t, "\r\n", "\n"), "\r", "\n")
	if t != "" && !strings.HasSuffix(t, "\n") {
		t += "\n"
	}
	return t
}

func (s *Server) postConfigPropose(w http.ResponseWriter, r *http.Request, ss *session) {
	cur, _, err := s.readConf()
	if err != nil {
		s.refuse(w, ss, http.StatusInternalServerError, err.Error())
		return
	}
	if conf.Checksum(cur) != r.PostForm.Get("sum") {
		s.refuse(w, ss, http.StatusConflict, "The configuration changed since you opened it (another save, or an edit on the server). Open it again and redo the edit.")
		return
	}
	var text string
	if r.PostForm.Get("mode") == "raw" {
		text = cleanText(r.PostForm.Get("text"))
		if strings.ContainsRune(text, 0) {
			s.refuse(w, ss, http.StatusBadRequest, "The text contains a NUL character.")
			return
		}
	} else {
		d := conf.Parse(cur)
		if err := applyForm(d, r.PostForm); err != nil {
			s.refuse(w, ss, http.StatusBadRequest, err.Error())
			return
		}
		text = d.String()
	}
	s.review(w, r, ss, cur, text, r.PostForm.Get("note"))
}

var lineRx = regexp.MustCompile(`^(set|del)\.([0-9]+)\.([a-z0-9_]+)$`)

// applyForm turns the form view's fields into edits of the document. Settings are found by line number and
// key, and the page carries the file's checksum, so an edit can never land on a different line.
func applyForm(d *conf.Doc, f map[string][]string) error {
	type edit struct {
		line     int
		key, val string
		del      bool
	}
	var edits []edit
	for name, v := range f {
		m := lineRx.FindStringSubmatch(name)
		if m == nil || len(v) == 0 {
			continue
		}
		n, _ := strconv.Atoi(m[2])
		if m[1] == "del" {
			edits = append(edits, edit{line: n, key: m[3], del: true})
		} else {
			edits = append(edits, edit{line: n, key: m[3], val: strings.TrimSpace(v[0])})
		}
	}
	deleted := map[int]bool{}
	for _, e := range edits {
		if e.del {
			deleted[e.line] = true
		}
	}
	// from the bottom up, so removing a line never moves one that is still to be edited
	sort.Slice(edits, func(i, j int) bool { return edits[i].line > edits[j].line })
	for _, e := range edits {
		switch {
		case e.del:
			if err := d.DeleteLine(e.line, e.key); err != nil {
				return err
			}
		case !deleted[e.line]:
			if err := d.SetLine(e.line, e.key, e.val); err != nil {
				return err
			}
		}
	}
	if k, n := strings.TrimSpace(first(f["new_kind"])), strings.TrimSpace(first(f["new_name"])); k != "" || n != "" {
		if k == "" || n == "" {
			return errors.New("to add a section, give both its kind and its name")
		}
		if err := d.AddSection(k + ":" + n); err != nil {
			return err
		}
		vals := f["new_val"]
		for i, key := range f["new_key"] {
			if key = strings.TrimSpace(key); key == "" || i >= len(vals) {
				continue
			}
			if err := d.Add(k+":"+n, key, strings.TrimSpace(vals[i])); err != nil {
				return err
			}
		}
	}
	sects, keys, vals := f["add_sect"], f["add_key"], f["add_val"]
	for i := range keys {
		k := strings.TrimSpace(keys[i])
		if k == "" || i >= len(sects) || i >= len(vals) {
			continue
		}
		if err := d.Add(strings.TrimSpace(sects[i]), k, strings.TrimSpace(vals[i])); err != nil {
			return err
		}
	}
	for name := range f {
		if rest, ok := strings.CutPrefix(name, "rm."); ok {
			if err := d.RemoveSection(rest); err != nil {
				return err
			}
		}
	}
	return nil
}

func first(v []string) string {
	if len(v) == 0 {
		return ""
	}
	return v[0]
}

func (s *Server) postConfigDraft(w http.ResponseWriter, r *http.Request, ss *session) {
	bigip := r.PostForm.Get("bigip")
	dir := filepath.Join(s.DataDir, "drafts")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		s.refuse(w, ss, http.StatusInternalServerError, "The drafts folder cannot be made.")
		return
	}
	p := runner.Params{"path": filepath.Join(dir, "draft-"+s.now().UTC().Format("20060102T150405Z")+".conf")}
	if bigip != "" {
		p["bigip"] = bigip
	}
	j, err := s.startJob(ss.User, "draft", p, "")
	if err != nil {
		s.failStart(w, r, ss, "draft", err)
		return
	}
	s.audit.log("job.start", ss.User, clientAddr(r), "draft "+cmp.Or(bigip, "every BIG-IP"))
	http.Redirect(w, r, "/jobs/"+j.ID, http.StatusSeeOther)
}

type bakView struct {
	N     int
	When  string
	Diff  string
	Same  bool
	Items int
}

func (s *Server) getConfigBackups(w http.ResponseWriter, r *http.Request, ss *session) {
	cur, _, err := s.readConf()
	if err != nil {
		s.refuse(w, ss, http.StatusInternalServerError, err.Error())
		return
	}
	var baks []bakView
	for n := 1; n <= 2; n++ {
		fi, err := os.Stat(s.bakPath(n))
		if err != nil {
			continue
		}
		b, err := os.ReadFile(s.bakPath(n))
		if err != nil {
			continue
		}
		bv := bakView{N: n, When: fi.ModTime().UTC().Format("2006-01-02 15:04 UTC")}
		bv.Diff = conf.Diff(cur, string(b), "now", fmt.Sprintf("backup %d", n))
		bv.Same = bv.Diff == ""
		baks = append(baks, bv)
	}
	d := struct {
		Baks []bakView
		Sum  string
	}{baks, conf.Checksum(cur)}
	s.render(w, "config-backups", http.StatusOK, s.pageFor(ss, "Configuration backups", d))
}

func (s *Server) postConfigRestore(w http.ResponseWriter, r *http.Request, ss *session) {
	n, _ := strconv.Atoi(r.PostForm.Get("n"))
	if n != 1 && n != 2 {
		s.refuse(w, ss, http.StatusBadRequest, "Choose backup 1 or 2.")
		return
	}
	cur, _, err := s.readConf()
	if err != nil {
		s.refuse(w, ss, http.StatusInternalServerError, err.Error())
		return
	}
	f, err := os.Open(s.bakPath(n))
	if err != nil {
		s.refuse(w, ss, http.StatusNotFound, "That backup does not exist.")
		return
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxConfigBody))
	if err != nil {
		s.refuse(w, ss, http.StatusInternalServerError, "The backup cannot be read.")
		return
	}
	s.review(w, r, ss, cur, string(b), fmt.Sprintf("restore of backup %d", n))
}
