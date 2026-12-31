// Package web is the GUI's HTTP server: sign-in, the dashboard and discovery. Every page needs a session;
// every state-changing request needs the session's CSRF token and a same-origin Origin header.
package web

import (
	"embed"
	"fmt"
	"html/template"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/lothortech/f5-cert-push/gui/internal/notify"
	"github.com/lothortech/f5-cert-push/gui/internal/runner"
	"github.com/lothortech/f5-cert-push/gui/internal/users"
)

//go:embed templates/*.html static/*
var assets embed.FS

type Server struct {
	Users   *users.Store
	Runner  *runner.Runner
	DataDir string
	// Hosts are extra Host header values accepted besides the loopback names.
	Hosts []string
	// Secure marks the cookie Secure; set when the server is reached over HTTPS.
	Secure bool
	// Notify is the alert list and the channels; opened by New.
	Notify *notify.Manager

	bg       bgState
	bgWG     sync.WaitGroup
	jobWG    sync.WaitGroup
	acc      *access
	sessions *sessionStore
	jobs     *jobStore
	plans    *planStore
	audit    *auditLog
	limiter  *addrLimiter
	pages    map[string]*template.Template
	nowFn    func() time.Time
}

func (s *Server) now() time.Time {
	if s.nowFn != nil {
		return s.nowFn()
	}
	return time.Now()
}

func New(u *users.Store, r *runner.Runner, dataDir string, hosts []string, secure bool) (*Server, error) {
	a, err := openAudit(filepath.Join(dataDir, "audit.log"))
	if err != nil {
		return nil, err
	}
	nm, err := notify.Open(dataDir)
	if err != nil {
		return nil, err
	}
	s := &Server{Notify: nm, Users: u, Runner: r, DataDir: dataDir, Hosts: hosts, Secure: secure,
		acc: &access{}, sessions: newSessionStore(), jobs: newJobStore(), plans: newPlanStore(), audit: a, limiter: newLimiter(), pages: map[string]*template.Template{}}
	funcs := template.FuncMap{
		"join":        strings.Join,
		"stamp":       func(t time.Time) string { return t.Local().Format("2006-01-02 15:04:05") },
		"rolecan":     func(r users.Role) bool { return r.CanRun() },
		"base":        filepath.Base,
		"icon":        icon,
		"list":        func(n int) []int { return make([]int, n) },
		"roleedit":    func(r users.Role) bool { return r.CanEditConfig() },
		"roleusers":   func(r users.Role) bool { return r.CanManageUsers() },
		"rolemanager": func(r users.Role) bool { return r == users.Manager },
		"intval": func(p *int) string {
			if p == nil {
				return ""
			}
			return strconv.Itoa(*p)
		},
	}
	ents, err := fs.ReadDir(assets, "templates")
	if err != nil {
		return nil, err
	}
	for _, e := range ents {
		if e.Name() == "layout.html" {
			continue
		}
		t, err := template.New("").Funcs(funcs).ParseFS(assets, "templates/layout.html", "templates/"+e.Name())
		if err != nil {
			return nil, fmt.Errorf("%s: %w", e.Name(), err)
		}
		s.pages[strings.TrimSuffix(e.Name(), ".html")] = t
	}
	return s, nil
}

// Close stops the background work and gives running jobs a few seconds to finish writing their results.
func (s *Server) Close() {
	s.bgWG.Wait()
	done := make(chan struct{})
	go func() { s.jobWG.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
	}
	s.Notify.Close()
	s.plans.closeAll()
	s.audit.close()
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	static, _ := fs.Sub(assets, "static")
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(static)))
	mux.HandleFunc("GET /login", s.getLogin)
	mux.HandleFunc("POST /login", s.postLogin)
	mux.HandleFunc("POST /logout", s.signedIn(s.postLogout))
	mux.HandleFunc("GET /{$}", s.signedIn(s.getDashboard))
	mux.HandleFunc("POST /check", s.signedIn(s.needRun(s.postCheck)))
	mux.HandleFunc("GET /discover", s.signedIn(s.getDiscover))
	mux.HandleFunc("POST /discover", s.signedIn(s.needRun(s.postDiscover)))
	mux.HandleFunc("GET /jobs/{id}", s.signedIn(s.getJob))
	mux.HandleFunc("GET /deploy", s.signedIn(s.needRun(s.getDeploy)))
	mux.HandleFunc("POST /deploy", s.signedIn(s.needRun(s.postDeploy)))
	mux.HandleFunc("GET /rename", s.signedIn(s.needRun(s.getRename)))
	mux.HandleFunc("POST /rename", s.signedIn(s.needRun(s.postRename)))
	mux.HandleFunc("GET /backups", s.signedIn(s.needRun(s.getBackups)))
	mux.HandleFunc("POST /backups", s.signedIn(s.needRun(s.postBackups)))
	mux.HandleFunc("POST /rollback", s.signedIn(s.needRun(s.postRollback)))
	mux.HandleFunc("GET /certs", s.signedIn(s.needRun(s.getCerts)))
	mux.HandleFunc("POST /certs", s.signedIn(s.needRun(s.postCerts)))
	mux.HandleFunc("GET /config", s.signedIn(s.needRun(s.getConfig)))
	mux.HandleFunc("GET /config/raw", s.signedIn(s.needEdit(s.getConfigRaw)))
	mux.HandleFunc("POST /config/propose", s.signedIn(s.needEdit(s.postConfigPropose)))
	mux.HandleFunc("POST /config/draft", s.signedIn(s.needEdit(s.postConfigDraft)))
	mux.HandleFunc("GET /config/backups", s.signedIn(s.needEdit(s.getConfigBackups)))
	mux.HandleFunc("POST /config/restore", s.signedIn(s.needEdit(s.postConfigRestore)))
	mux.HandleFunc("GET /ssh", s.signedIn(s.needEdit(s.getSSH)))
	mux.HandleFunc("POST /ssh/key", s.signedIn(s.needEdit(s.postSSHKey)))
	mux.HandleFunc("GET /ssh/key", s.signedIn(s.needEdit(s.getSSHKey)))
	mux.HandleFunc("POST /ssh/use", s.signedIn(s.needEdit(s.postSSHUse)))
	mux.HandleFunc("POST /ssh/hostkey", s.signedIn(s.needEdit(s.postSSHHostKey)))
	mux.HandleFunc("POST /ssh/pin", s.signedIn(s.needEdit(s.postSSHPin)))
	mux.HandleFunc("POST /ssh/test", s.signedIn(s.needEdit(s.postSSHTest)))
	mux.HandleFunc("GET /lab", s.signedIn(s.needEdit(s.needLab(s.getLab))))
	mux.HandleFunc("POST /lab/build", s.signedIn(s.needEdit(s.needLab(s.postLabBuild))))
	mux.HandleFunc("POST /lab/reset", s.signedIn(s.needEdit(s.needLab(s.postLabReset))))
	mux.HandleFunc("POST /lab/remove", s.signedIn(s.needEdit(s.needLab(s.postLabRemove))))
	mux.HandleFunc("GET /lab/guide", s.signedIn(s.needEdit(s.needLab(s.getLabGuide))))
	mux.HandleFunc("GET /lab/file", s.signedIn(s.needEdit(s.needLab(s.getLabFile))))
	mux.HandleFunc("GET /lab/received.zip", s.signedIn(s.needEdit(s.needLab(s.getLabZip))))
	mux.HandleFunc("GET /users", s.signedIn(s.needUsers(s.getUsers)))
	mux.HandleFunc("POST /users", s.signedIn(s.needUsers(s.postUser)))
	mux.HandleFunc("GET /account", s.signedIn(s.getAccount))
	mux.HandleFunc("POST /account", s.signedIn(s.postAccount))
	mux.HandleFunc("GET /settings", s.signedIn(s.needManager(s.getSettings)))
	mux.HandleFunc("POST /settings", s.signedIn(s.needManager(s.postSettings)))
	mux.HandleFunc("GET /audit", s.signedIn(s.needManager(s.getAudit)))
	mux.HandleFunc("GET /notifications", s.signedIn(s.getNotifications))
	mux.HandleFunc("POST /notifications/ack", s.signedIn(s.needRun(s.postNotifyAck)))
	mux.HandleFunc("GET /notifications/settings", s.signedIn(s.needManager(s.getNotifySettings)))
	mux.HandleFunc("POST /notifications/settings", s.signedIn(s.needManager(s.postNotifySettings)))
	mux.HandleFunc("POST /notifications/test", s.signedIn(s.needManager(s.postNotifyTest)))
	mux.HandleFunc("POST /confirm", s.signedIn(s.needRun(s.postConfirm)))
	return s.gate(s.guard(mux))
}

// guard adds the security headers, refuses a Host header that is not ours (DNS rebinding), and refuses a
// state-changing request from another origin.
func (s *Server) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		// not "no-referrer": with it browsers send "Origin: null" on our own forms, which the check below refuses
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Cache-Control", "no-store")
		if s.isSecure(r) {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		if !s.hostOK(r.Host) {
			http.Error(w, "unknown host name", http.StatusMisdirectedRequest)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if o := r.Header.Get("Origin"); o != "" {
				u, err := url.Parse(o)
				if err != nil || !strings.EqualFold(u.Host, r.Host) {
					http.Error(w, "cross-origin request refused", http.StatusForbidden)
					return
				}
			} else if r.Header.Get("Sec-Fetch-Site") == "cross-site" {
				http.Error(w, "cross-origin request refused", http.StatusForbidden)
				return
			}
			limit := int64(64 << 10)
			if r.URL.Path == "/certs" {
				limit = maxUploadBody
			} else if strings.HasPrefix(r.URL.Path, "/config") {
				limit = maxConfigBody
			}
			r.Body = http.MaxBytesReader(w, r.Body, limit)
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) hostOK(host string) bool {
	hn := host
	if h, _, err := net.SplitHostPort(host); err == nil {
		hn = h
	}
	hn = strings.Trim(hn, "[]")
	switch strings.ToLower(hn) {
	case "localhost", "127.0.0.1", "::1":
		return true
	}
	for _, h := range append(append([]string(nil), s.Hosts...), s.acc.publicHosts()...) {
		if strings.EqualFold(h, hn) || strings.EqualFold(h, host) {
			return true
		}
	}
	return false
}

// clientAddr is the address of whoever is really asking: the connecting address, or (only when that is a
// proxy the manager named) the client the proxy reports. gate() works it out once per request.
func clientAddr(r *http.Request) string {
	if v, ok := r.Context().Value(addrKey{}).(string); ok {
		return v
	}
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

type ctxHandler func(w http.ResponseWriter, r *http.Request, ss *session)

// signedIn runs h for a valid session. A state-changing request must carry the session's CSRF token.
func (s *Server) signedIn(h ctxHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var ss *session
		if c, err := r.Cookie(cookieName); err == nil {
			ss = s.sessions.get(c.Value, s.now())
		}
		if ss == nil {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		// the role may have changed, or the account gone, since the sign-in
		acct, ok := s.Users.Get(ss.User)
		if !ok {
			s.sessions.destroyUser(ss.User)
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		if hashTag(acct.Hash) != ss.HashTag { // the password was changed: every older session ends
			s.sessions.destroyUser(ss.User)
			s.audit.log("session.ended", ss.User, clientAddr(r), "password changed")
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		ss.Role = acct.Role
		if r.Method == http.MethodPost {
			var perr error
			if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
				// the whole body is capped below maxMemory, so nothing (a private key) is written to a temp file
				perr = r.ParseMultipartForm(maxUploadBody + 1<<20)
			} else {
				perr = r.ParseForm()
			}
			if perr != nil || !csrfEqual(r.PostForm.Get("csrf"), ss.CSRF) {
				http.Error(w, "the form has expired: go back, reload the page and try again", http.StatusForbidden)
				return
			}
		}
		h(w, r, ss)
	}
}

func (s *Server) needRun(h ctxHandler) ctxHandler {
	return func(w http.ResponseWriter, r *http.Request, ss *session) {
		if !ss.Role.CanRun() {
			s.audit.log("denied", ss.User, clientAddr(r), r.Method+" "+r.URL.Path)
			http.Error(w, "your role is read-only", http.StatusForbidden)
			return
		}
		h(w, r, ss)
	}
}

// needEdit is needRun for the pages that change the configuration file: manager and admins only.
func (s *Server) needEdit(h ctxHandler) ctxHandler {
	return func(w http.ResponseWriter, r *http.Request, ss *session) {
		if !ss.Role.CanEditConfig() {
			s.audit.log("denied", ss.User, clientAddr(r), r.Method+" "+r.URL.Path)
			http.Error(w, "only the manager and admins can edit the configuration", http.StatusForbidden)
			return
		}
		h(w, r, ss)
	}
}

type page struct {
	Title string
	User  string
	Role  users.Role
	CSRF  string
	Error string
	Data  any
	// Alerts counts what the banner shows (unacknowledged alerts), AlertSev the most serious of them.
	Alerts   int
	AlertSev string
	// Lab: the training-lab pages are turned on.
	Lab bool
	// Menu is the left menu for this role, with the current page marked; render fills it in.
	Menu []navGroup
}

func (s *Server) render(w http.ResponseWriter, name string, status int, p page) {
	t, ok := s.pages[name]
	if !ok {
		http.Error(w, "no such page", http.StatusInternalServerError)
		return
	}
	if p.User != "" {
		p.Alerts, p.AlertSev = s.Notify.Unacked(p.Role.CanManageUsers())
		current := navOf[name]
		if j, ok := p.Data.(jobView); ok {
			current = navOfAction[j.Action]
		}
		p.Menu = menu(p.Role, p.Lab, current)
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := t.ExecuteTemplate(w, "layout", p); err != nil {
		fmt.Fprintf(w, "<!-- template error -->")
	}
}

func (s *Server) pageFor(ss *session, title string, data any) page {
	return page{Title: title, User: ss.User, Role: ss.Role, CSRF: ss.CSRF, Data: data, Lab: s.acc.labOn()}
}

// maxUploadBody caps a certificate upload: 10 files of 1 MiB, plus the form's own overhead.
// maxConfigBody caps a configuration submitted for review: far more than any real file.
const maxConfigBody = 512 << 10

const maxUploadBody = 10<<20 + 256<<10
