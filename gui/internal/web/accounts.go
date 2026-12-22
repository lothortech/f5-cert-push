package web

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/lothortech/f5-cert-push/gui/internal/settings"
	"github.com/lothortech/f5-cert-push/gui/internal/users"
)

// needUsers: the manager and admins manage accounts.
func (s *Server) needUsers(h ctxHandler) ctxHandler {
	return func(w http.ResponseWriter, r *http.Request, ss *session) {
		if !ss.Role.CanManageUsers() {
			s.audit.log("denied", ss.User, clientAddr(r), r.Method+" "+r.URL.Path)
			http.Error(w, "only the manager and admins can manage accounts", http.StatusForbidden)
			return
		}
		h(w, r, ss)
	}
}

// needManager: Settings and the audit log are the manager's alone.
func (s *Server) needManager(h ctxHandler) ctxHandler {
	return func(w http.ResponseWriter, r *http.Request, ss *session) {
		if ss.Role != users.Manager {
			s.audit.log("denied", ss.User, clientAddr(r), r.Method+" "+r.URL.Path)
			http.Error(w, "only the manager can do this", http.StatusForbidden)
			return
		}
		h(w, r, ss)
	}
}

// canManage says whether actor may change the target account (and, for a role change, grant role to).
// The manager can change anyone but themself; an admin only ordinary users and viewers, and can only make
// ordinary users and viewers.
func canManage(actor users.Role, target users.Role) bool {
	switch actor {
	case users.Manager:
		return target != users.Manager
	case users.Admin:
		return target == users.User || target == users.Viewer
	}
	return false
}

func canGrant(actor users.Role, role users.Role) bool {
	if actor == users.Manager {
		return role == users.Admin || role == users.User || role == users.Viewer
	}
	return actor == users.Admin && (role == users.User || role == users.Viewer)
}

type userRow struct {
	users.Account
	Locked bool
	Can    bool
}

type usersView struct {
	Rows  []userRow
	Roles []users.Role
	Msg   string
	Err   string
}

func (s *Server) usersPage(w http.ResponseWriter, ss *session, status int, msg, errText string) {
	v := usersView{Msg: msg, Err: errText}
	now := s.now()
	for _, a := range s.Users.List() {
		v.Rows = append(v.Rows, userRow{Account: a, Locked: a.LockedUntil.After(now), Can: canManage(ss.Role, a.Role) && a.Name != ss.User})
	}
	for _, r := range []users.Role{users.Admin, users.User, users.Viewer} {
		if canGrant(ss.Role, r) {
			v.Roles = append(v.Roles, r)
		}
	}
	s.render(w, "users", status, s.pageFor(ss, "Accounts", v))
}

func (s *Server) getUsers(w http.ResponseWriter, r *http.Request, ss *session) {
	s.usersPage(w, ss, http.StatusOK, "", "")
}

// userAction does one account change and shows the list again with the outcome.
func (s *Server) postUser(w http.ResponseWriter, r *http.Request, ss *session) {
	op, name := r.PostForm.Get("op"), r.PostForm.Get("name")
	addr := clientAddr(r)
	fail := func(err error) {
		s.audit.log("user."+op+".refused", ss.User, addr, name+": "+err.Error())
		s.usersPage(w, ss, http.StatusBadRequest, "", err.Error())
	}
	if op == "add" {
		role := users.Role(r.PostForm.Get("role"))
		if !canGrant(ss.Role, role) {
			fail(errNotAllowed)
			return
		}
		if err := s.Users.Add(name, role, r.PostForm.Get("password")); err != nil {
			fail(err)
			return
		}
		s.audit.log("user.add", ss.User, addr, name+" as "+string(role))
		s.usersPage(w, ss, http.StatusOK, "Account "+name+" created.", "")
		return
	}
	target, ok := s.Users.Get(name)
	if !ok {
		fail(users.ErrNoUser)
		return
	}
	if name == ss.User || !canManage(ss.Role, target.Role) {
		fail(errNotAllowed)
		return
	}
	var err error
	var done string
	switch op {
	case "password":
		err = s.Users.SetPassword(name, r.PostForm.Get("password"))
		done = "Password for " + name + " changed; they are signed out."
	case "role":
		role := users.Role(r.PostForm.Get("role"))
		if !canGrant(ss.Role, role) {
			err = errNotAllowed
			break
		}
		err = s.Users.SetRole(name, role)
		done = name + " is now " + string(role) + "."
	case "unlock":
		err = s.Users.Unlock(name)
		done = name + " is unlocked."
	case "remove":
		err = s.Users.Remove(name)
		done = "Account " + name + " removed."
	default:
		err = errNotAllowed
	}
	if err != nil {
		fail(err)
		return
	}
	if op != "unlock" {
		s.sessions.destroyUser(name)
	}
	s.audit.log("user."+op, ss.User, addr, name)
	s.usersPage(w, ss, http.StatusOK, done, "")
}

type notAllowed struct{}

func (notAllowed) Error() string { return "you are not allowed to do that to this account" }

var errNotAllowed error = notAllowed{}

// ---- own password

type accountView struct{ Msg, Err string }

func (s *Server) getAccount(w http.ResponseWriter, r *http.Request, ss *session) {
	s.render(w, "account", http.StatusOK, s.pageFor(ss, "My password", accountView{}))
}

// postAccount changes the signed-in person's own password. The current one is checked through the normal
// sign-in path, so guessing it here counts toward the same lockout. Every session of the account ends, and
// this one is replaced.
func (s *Server) postAccount(w http.ResponseWriter, r *http.Request, ss *session) {
	addr := clientAddr(r)
	show := func(status int, msg, e string) {
		s.render(w, "account", status, s.pageFor(ss, "My password", accountView{Msg: msg, Err: e}))
	}
	if r.PostForm.Get("new") != r.PostForm.Get("again") {
		show(http.StatusBadRequest, "", "The two new passwords are not the same.")
		return
	}
	if _, err := s.Users.Authenticate(ss.User, r.PostForm.Get("current"), addr, s.now()); err != nil {
		s.audit.log("password.refused", ss.User, addr, "current password wrong or account locked")
		show(http.StatusBadRequest, "", "The current password is not right.")
		return
	}
	if err := s.Users.SetPassword(ss.User, r.PostForm.Get("new")); err != nil {
		show(http.StatusBadRequest, "", err.Error())
		return
	}
	s.audit.log("password.changed", ss.User, addr, "")
	s.sessions.destroyUser(ss.User)
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: s.isSecure(r), SameSite: http.SameSiteStrictMode})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// ---- settings

func (s *Server) settingsPath() string { return filepath.Join(s.DataDir, "settings.json") }

type settingsView struct {
	S         settings.Settings
	LabFound  bool // the lab scripts are beside the tool
	Allow     string
	Proxies   string
	Hosts     string
	Msg, Err  string
	YourAddr  string
	NeedStart bool
	Host      string
	Port      string
}

func lines(l []string) string { return strings.Join(l, "\n") }

func (s *Server) settingsPage(w http.ResponseWriter, r *http.Request, ss *session, status int, st settings.Settings, msg, errText string, restart bool) {
	h, p, _ := net.SplitHostPort(st.Listen)
	s.render(w, "settings", status, s.pageFor(ss, "Settings", settingsView{Host: h, Port: p, S: st, Allow: lines(st.Allow), Proxies: lines(st.TrustedProxies),
		Hosts: lines(st.PublicHosts), Msg: msg, Err: errText, YourAddr: clientAddr(r), NeedStart: restart, LabFound: s.Runner.LabAvailable()}))
}

func (s *Server) getSettings(w http.ResponseWriter, r *http.Request, ss *session) {
	st, err := settings.Load(s.settingsPath())
	if err != nil {
		st = settings.Default()
	}
	s.settingsPage(w, r, ss, http.StatusOK, st, "", "", false)
}

func splitLines(v string) []string {
	var out []string
	for _, l := range strings.FieldsFunc(v, func(r rune) bool { return r == '\n' || r == '\r' || r == ',' }) {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

func (s *Server) postSettings(w http.ResponseWriter, r *http.Request, ss *session) {
	old, _ := settings.Load(s.settingsPath())
	st := old
	f := r.PostForm
	port := strings.TrimSpace(f.Get("port"))
	host := strings.TrimSpace(f.Get("listen_host"))
	st.Listen = host + ":" + port
	st.Allow = splitLines(f.Get("allow"))
	st.TrustedProxies = splitLines(f.Get("proxies"))
	st.PublicHosts = splitLines(f.Get("hosts"))
	st.TLS = f.Get("tls")
	st.CertFile, st.KeyFile = strings.TrimSpace(f.Get("cert_file")), strings.TrimSpace(f.Get("key_file"))
	st.IdleMinutes, _ = strconv.Atoi(f.Get("idle"))
	st.MaxHours, _ = strconv.Atoi(f.Get("max"))
	st.Lab = f.Get("lab") == "yes"
	addr := clientAddr(r)
	fail := func(msg string) {
		s.audit.log("settings.refused", ss.User, addr, msg)
		s.settingsPage(w, r, ss, http.StatusBadRequest, st, "", msg, false)
	}
	if err := st.Validate(); err != nil {
		fail(err.Error())
		return
	}
	// do not let the manager lock themself out: the address making this request must stay allowed
	if st.Remote() || s.Bound() {
		nets, _ := settings.ParseNets(st.Allow)
		if len(nets) == 0 {
			nets = s.acc.allowList()
		}
		if a, err := netip.ParseAddr(addr); err != nil || !(a.Unmap().IsLoopback() || settings.Contains(nets, a)) {
			fail("Your own address (" + addr + ") is not in the allowed sources, so you would be locked out. Add it, or the network it is in.")
			return
		}
	}
	if st.TLS == settings.TLSCustom {
		if fi, err := os.Stat(st.CertFile); err != nil || !fi.Mode().IsRegular() {
			fail("The certificate file cannot be read by this service.")
			return
		}
		if fi, err := os.Stat(st.KeyFile); err != nil || !fi.Mode().IsRegular() {
			fail("The key file cannot be read by this service.")
			return
		}
	}
	if err := settings.Save(s.settingsPath(), st); err != nil {
		fail(err.Error())
		return
	}
	if err := s.ApplySettings(st, s.acc.direct); err != nil {
		fail(err.Error())
		return
	}
	s.audit.log("settings.saved", ss.User, addr, "listen "+st.Listen+", allow "+strings.Join(st.Allow, " ")+", tls "+st.TLS+", lab "+map[bool]string{true: "on", false: "off"}[st.Lab])
	restart := st.Listen != old.Listen || st.TLS != old.TLS || st.CertFile != old.CertFile || st.KeyFile != old.KeyFile
	msg := "Saved. Sources, proxies, host names, session lengths and the lab pages apply now."
	if restart {
		msg = "Saved. The address, port and HTTPS settings take effect when the service is restarted."
	}
	s.settingsPage(w, r, ss, http.StatusOK, st, msg, "", restart)
}

// ---- audit log

type auditView struct {
	Lines  []auditEvent
	Filter string
	Total  int
}

// getAudit shows the newest events (last 512 KiB of the file), newest first, optionally filtered by text.
func (s *Server) getAudit(w http.ResponseWriter, r *http.Request, ss *session) {
	filter := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	v := auditView{Filter: r.URL.Query().Get("q")}
	f, err := os.Open(filepath.Join(s.DataDir, "audit.log"))
	if err == nil {
		defer f.Close()
		const tail = 512 << 10
		if fi, e := f.Stat(); e == nil && fi.Size() > tail {
			f.Seek(fi.Size()-tail, io.SeekStart)
		}
		rd := bufio.NewReaderSize(f, 64<<10)
		var all []auditEvent
		for {
			line, isPrefix, err := rd.ReadLine()
			if err != nil {
				break
			}
			if isPrefix { // a line that is too long: skip all of it and carry on with the next
				for isPrefix && err == nil {
					_, isPrefix, err = rd.ReadLine()
				}
				continue
			}
			var e auditEvent
			if jsonUnmarshal(line, &e) != nil || e.Event == "" {
				continue // the first line of the tail may be cut off
			}
			all = append(all, e)
		}
		v.Total = len(all)
		for i := len(all) - 1; i >= 0 && len(v.Lines) < 500; i-- {
			e := all[i]
			if filter != "" && !strings.Contains(strings.ToLower(e.Event+" "+e.User+" "+e.Addr+" "+e.Detail), filter) {
				continue
			}
			v.Lines = append(v.Lines, e)
		}
	}
	s.render(w, "audit", http.StatusOK, s.pageFor(ss, "Audit log", v))
}
