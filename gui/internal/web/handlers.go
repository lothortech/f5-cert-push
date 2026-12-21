package web

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/lothortech/f5-cert-push/gui/internal/notify"
	"github.com/lothortech/f5-cert-push/gui/internal/runner"
	"github.com/lothortech/f5-cert-push/gui/internal/users"
)

func (s *Server) getLogin(w http.ResponseWriter, r *http.Request) {
	data := map[string]bool{"NoAccounts": s.Users.Count() == 0}
	s.render(w, "login", http.StatusOK, page{Title: "Sign in", Data: data})
}

const loginFailed = "Invalid user name or password, or the account is locked. Try again later."

func (s *Server) postLogin(w http.ResponseWriter, r *http.Request) {
	addr := clientAddr(r)
	now := s.now()
	fail := func(status int, msg string) {
		s.render(w, "login", status, page{Title: "Sign in", Error: msg, Data: map[string]bool{"NoAccounts": s.Users.Count() == 0}})
	}
	if !s.limiter.allow(addr, now) {
		s.audit.log("login.blocked", "", addr, "too many failures from this address")
		fail(http.StatusTooManyRequests, "Too many failed sign-ins from this address. Wait a few minutes.")
		return
	}
	if err := r.ParseForm(); err != nil {
		fail(http.StatusBadRequest, "The form could not be read.")
		return
	}
	name, pw := r.PostForm.Get("user"), r.PostForm.Get("password")
	if len(name) > 256 || len(pw) > 1024 {
		fail(http.StatusBadRequest, loginFailed)
		return
	}
	lg, err := s.Users.Authenticate(name, pw, addr, now)
	if err != nil {
		var le users.LockedError
		reason := "bad password or unknown user"
		if errors.As(err, &le) {
			reason = "account locked until " + le.Until.Format(time.RFC3339)
		}
		s.audit.log("login.failed", name, addr, reason)
		if errors.As(err, &le) {
			s.Notify.Raise(notify.Cond{Key: "sec:lockout:" + name + ":" + le.Until.UTC().Format(time.RFC3339), Kind: notify.KindSecurity, Severity: notify.High, OneShot: true,
				Title:  "The account " + shortText(name, 64) + " is locked out",
				Detail: "Too many failed sign-ins; locked until " + le.Until.UTC().Format(time.RFC3339) + ". Last attempt from " + addr + ".",
				Hint:   "If this was not the owner, someone is guessing the password. A manager or admin can unlock the account on the Accounts page."})
		}
		fail(http.StatusUnauthorized, loginFailed)
		return
	}
	s.limiter.forgive(addr)
	tok, _ := s.sessions.create(lg.Account.Name, lg.Account.Role, addr, hashTag(lg.Account.Hash), now)
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: tok, Path: "/", HttpOnly: true, Secure: s.isSecure(r), SameSite: http.SameSiteStrictMode})
	s.audit.log("login.ok", lg.Account.Name, addr, "")
	if lg.NewAddress {
		s.audit.log("login.new-address", lg.Account.Name, addr, "the previous sign-in came from another address")
		s.Notify.Raise(notify.Cond{Key: "sec:newaddr:" + lg.Account.Name + ":" + addr, Kind: notify.KindSecurity, Severity: notify.Info, OneShot: true,
			Title:  shortText(lg.Account.Name, 64) + " signed in from a new address",
			Detail: "Signed in from " + addr + "; the previous sign-in came from another address.",
			Hint:   "If this was not them, change the password on the Accounts page and review the audit log."})
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) postLogout(w http.ResponseWriter, r *http.Request, ss *session) {
	if c, err := r.Cookie(cookieName); err == nil {
		s.sessions.destroy(c.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: s.isSecure(r), SameSite: http.SameSiteStrictMode})
	s.audit.log("logout", ss.User, clientAddr(r), "")
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

type dashData struct {
	List      *Envelope
	ListErr   string
	LastCheck *Job
	Runs      []RunRecord
	Busy      bool
}

func (s *Server) getDashboard(w http.ResponseWriter, r *http.Request, ss *session) {
	d := dashData{LastCheck: s.loadLastCheck()}
	res, err := s.Runner.Run(r.Context(), "list", nil, nil)
	switch {
	case err != nil:
		d.ListErr = err.Error()
	default:
		var env Envelope
		if jsonUnmarshal(res.Stdout, &env) != nil || env.Schema != 1 {
			d.ListErr = "the tool gave no usable answer: " + trimText(res.Stderr, 600)
		} else if env.ExitCode != 0 {
			d.ListErr = "the configuration has problems: " + joinMax(env.Errors, 5)
			d.List = &env
		} else {
			d.List = &env
			d.Runs = recentRuns(env.BackupDir, 10)
		}
	}
	s.render(w, "dashboard", http.StatusOK, s.pageFor(ss, "Dashboard", d))
}

func (s *Server) postCheck(w http.ResponseWriter, r *http.Request, ss *session) {
	if env, err := s.loadList(r.Context()); err == nil && !env.anyEnabled() {
		s.refuse(w, ss, http.StatusConflict, "There is nothing to check yet: no deployment in the configuration is enabled (enabled = yes).")
		return
	}
	s.start(w, r, ss, "check", nil)
}

func (s *Server) postDiscover(w http.ResponseWriter, r *http.Request, ss *session) {
	s.start(w, r, ss, "discover", runner.Params{"bigip": r.PostForm.Get("bigip")})
}

func (s *Server) start(w http.ResponseWriter, r *http.Request, ss *session, action string, p runner.Params) {
	j, err := s.startJob(ss.User, action, p, "")
	if err != nil {
		s.failStart(w, r, ss, action, err)
		return
	}
	s.audit.log("job.start", ss.User, clientAddr(r), action+" "+paramText(p))
	http.Redirect(w, r, "/jobs/"+j.ID, http.StatusSeeOther)
}

type jobView struct {
	Job
	Plan   *plan // the plan this job is the dry run of, when it may be confirmed now
	Config string
	Draft  string // the name of the draft this job wrote, when it wrote one
}

func (s *Server) getJob(w http.ResponseWriter, r *http.Request, ss *session) {
	j, ok := s.jobs.get(r.PathValue("id"))
	if !ok {
		p := s.pageFor(ss, "Not found", nil)
		p.Error = "No such job. Jobs are kept in memory for a while and are lost when the service restarts."
		s.render(w, "error", http.StatusNotFound, p)
		return
	}
	v := jobView{Job: j, Config: s.Runner.Config}
	if p := j.Params["path"]; j.Action == "draft" && j.Done && p != "" {
		if _, err := os.Stat(p); err == nil {
			v.Draft = filepath.Base(p)
		}
	}
	if j.PlanID != "" && j.Done && ss.Role.CanRun() {
		if pl, ok := s.plans.get(j.PlanID, s.now()); ok && pl.User == ss.User && pl.Ready && !pl.Used {
			v.Plan = &pl
		}
	}
	s.render(w, "job", http.StatusOK, s.pageFor(ss, j.Title(), v))
}

func (s *Server) getDiscover(w http.ResponseWriter, r *http.Request, ss *session) {
	d := struct {
		Bigips []Bigip
		Err    string
	}{}
	res, err := s.Runner.Run(r.Context(), "list", nil, nil)
	var env Envelope
	switch {
	case err != nil:
		d.Err = err.Error()
	case jsonUnmarshal(res.Stdout, &env) != nil || env.Schema != 1 || env.ExitCode != 0:
		d.Err = "the configuration could not be read: " + joinMax(env.Errors, 5)
	default:
		d.Bigips = env.AllBigips
	}
	s.render(w, "discover", http.StatusOK, s.pageFor(ss, "Discover", d))
}
