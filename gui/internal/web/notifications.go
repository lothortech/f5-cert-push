package web

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/lothortech/f5-cert-push/gui/internal/notify"
)

type notifyView struct {
	Active     []notify.Alert
	History    []notify.Alert
	Unreadable int
	LastScan   time.Time
	LastCheck  time.Time
	Every      int // hours between scheduled checks; 0 = off
}

func (s *Server) getNotifications(w http.ResponseWriter, r *http.Request, ss *session) {
	sec := ss.Role.CanManageUsers()
	bad, scan, chk := s.bg.get()
	v := notifyView{Active: s.Notify.Active(sec), History: s.Notify.History(30, sec), Unreadable: bad, LastScan: scan, LastCheck: chk,
		Every: s.Notify.Config().CheckHours}
	s.render(w, "notifications", http.StatusOK, s.pageFor(ss, "Notifications", v))
}

func (s *Server) postNotifyAck(w http.ResponseWriter, r *http.Request, ss *session) {
	if id := r.PostForm.Get("id"); id != "" {
		if s.Notify.Ack(id, ss.User, ss.Role.CanManageUsers()) {
			s.audit.log("notify.ack", ss.User, clientAddr(r), id)
		}
	} else if r.PostForm.Get("all") == "1" {
		n := s.Notify.AckAll(ss.User, ss.Role.CanManageUsers())
		s.audit.log("notify.ack", ss.User, clientAddr(r), "all ("+strconv.Itoa(n)+")")
	}
	http.Redirect(w, r, "/notifications", http.StatusSeeOther)
}

type notifySettingsView struct {
	C      notify.Redacted
	Kinds  []kindView
	To     string
	Msg    string
	Err    string
	Status map[string]notify.ChannelStatus
}

type kindView struct {
	Kind, Label string
	On          bool
}

func (s *Server) notifySettingsPage(w http.ResponseWriter, ss *session, status int, msg, errText string) {
	c := s.Notify.Config()
	v := notifySettingsView{C: c.Redact(), To: strings.Join(c.Email.To, "\n"), Msg: msg, Err: errText, Status: s.Notify.Statuses()}
	for _, k := range notify.Kinds {
		v.Kinds = append(v.Kinds, kindView{k.Kind, k.Label, !c.Off[k.Kind]})
	}
	s.render(w, "notify-settings", status, s.pageFor(ss, "Notification settings", v))
}

func (s *Server) getNotifySettings(w http.ResponseWriter, r *http.Request, ss *session) {
	s.notifySettingsPage(w, ss, http.StatusOK, "", "")
}

func atoi(v string) int { n, _ := strconv.Atoi(strings.TrimSpace(v)); return n }

// formConfig builds the new settings from the form; a secret left empty stays as it was.
func formConfig(old notify.Config, f map[string][]string) notify.Config {
	get := func(k string) string {
		if v := f[k]; len(v) > 0 {
			return strings.TrimSpace(v[0])
		}
		return ""
	}
	c := old
	c.ExpiryDays, c.ReminderHours, c.CheckHours = atoi(get("expiry_days")), atoi(get("reminder_hours")), atoi(get("check_hours"))
	c.Off = map[string]bool{}
	for _, k := range notify.Kinds {
		if get("rule_"+k.Kind) != "on" {
			c.Off[k.Kind] = true
		}
	}
	c.Webhook.Enabled = get("webhook_on") == "on"
	if u := get("webhook_url"); u != "" {
		c.Webhook.URL = u
	}
	if get("webhook_clear") == "on" {
		c.Webhook.URL = ""
	}
	c.Syslog = notify.SyslogConfig{Enabled: get("syslog_on") == "on", Network: get("syslog_net"), Addr: get("syslog_addr")}
	e := notify.EmailConfig{Enabled: get("email_on") == "on", Host: get("email_host"), Port: atoi(get("email_port")),
		Security: get("email_sec"), User: get("email_user"), From: get("email_from"), Password: old.Email.Password}
	for _, l := range splitLines(strings.Join(f["email_to"], "\n")) {
		e.To = append(e.To, l)
	}
	if p := get("email_pass"); p != "" {
		e.Password = p
	}
	if get("email_pass_clear") == "on" {
		e.Password = ""
	}
	c.Email = e
	return c
}

func (s *Server) postNotifySettings(w http.ResponseWriter, r *http.Request, ss *session) {
	c := formConfig(s.Notify.Config(), r.PostForm)
	if err := s.Notify.SetConfig(c); err != nil {
		s.notifySettingsPage(w, ss, http.StatusBadRequest, "", err.Error())
		return
	}
	s.audit.log("notify.settings", ss.User, clientAddr(r), "saved")
	s.notifySettingsPage(w, ss, http.StatusOK, "Saved. The scheduled check picks up a new interval within ten minutes.", "")
}

func (s *Server) postNotifyTest(w http.ResponseWriter, r *http.Request, ss *session) {
	ch := r.PostForm.Get("channel")
	if ch != "webhook" && ch != "syslog" && ch != "email" {
		http.Error(w, "unknown channel", http.StatusBadRequest)
		return
	}
	// what was typed in the form is saved first, so the test uses what the page shows
	if r.PostForm.Get("save") == "1" {
		if err := s.Notify.SetConfig(formConfig(s.Notify.Config(), r.PostForm)); err != nil {
			s.notifySettingsPage(w, ss, http.StatusBadRequest, "", err.Error())
			return
		}
	}
	err := s.Notify.Test(ch)
	s.audit.log("notify.test", ss.User, clientAddr(r), ch)
	if err != nil {
		s.notifySettingsPage(w, ss, http.StatusOK, "", "The "+ch+" test failed: "+shortText(err.Error(), 300))
		return
	}
	s.notifySettingsPage(w, ss, http.StatusOK, "The "+ch+" test message was sent.", "")
}
