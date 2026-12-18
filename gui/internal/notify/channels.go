package notify

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Config is what the manager can change. The webhook address and the SMTP password are secrets: they are kept
// in notify.json (0600) and the pages never show them again (see Redacted).
type Config struct {
	ExpiryDays    int             `json:"expiry_days"`    // alert when a certificate expires within this many days; 0 = off
	ReminderHours int             `json:"reminder_hours"` // a lasting condition is repeated this often
	CheckHours    int             `json:"check_hours"`    // the scheduled check; 0 = off
	Off           map[string]bool `json:"off,omitempty"`  // rules switched off, by kind

	Webhook WebhookConfig `json:"webhook"`
	Syslog  SyslogConfig  `json:"syslog"`
	Email   EmailConfig   `json:"email"`
}

type WebhookConfig struct {
	Enabled bool   `json:"enabled"`
	URL     string `json:"url"` // secret
}

type SyslogConfig struct {
	Enabled bool   `json:"enabled"`
	Network string `json:"network"` // udp or tcp
	Addr    string `json:"addr"`    // host:port
}

type EmailConfig struct {
	Enabled  bool     `json:"enabled"`
	Host     string   `json:"host"`
	Port     int      `json:"port"`
	Security string   `json:"security"` // none, starttls or tls
	User     string   `json:"user"`
	Password string   `json:"password"` // secret
	From     string   `json:"from"`
	To       []string `json:"to"`
}

// DefaultConfig: the GUI list is on; the three outside channels are off; the decided defaults for the rest.
func DefaultConfig() Config {
	return Config{ExpiryDays: 21, ReminderHours: 24, CheckHours: 12, Off: map[string]bool{},
		Syslog: SyslogConfig{Network: "udp", Addr: "127.0.0.1:514"},
		Email:  EmailConfig{Port: 587, Security: "starttls"}}
}

func (c Config) reminder() time.Duration {
	h := c.ReminderHours
	if h < 1 {
		h = 24
	}
	return time.Duration(h) * time.Hour
}

// CheckEvery is the interval of the scheduled check (0 = off).
func (c Config) CheckEvery() time.Duration { return time.Duration(c.CheckHours) * time.Hour }

// Redacted is the configuration with the secrets replaced by whether they are set.
type Redacted struct {
	Config
	WebhookSet  bool
	PasswordSet bool
}

func (c Config) Redact() Redacted {
	r := Redacted{Config: c, WebhookSet: c.Webhook.URL != "", PasswordSet: c.Email.Password != ""}
	r.Webhook.URL, r.Email.Password = "", ""
	return r
}

// Validate checks a configuration before it is saved.
func (c Config) Validate() error {
	if c.ExpiryDays < 0 || c.ExpiryDays > 365 {
		return errors.New("the expiry warning must be 0 (off) to 365 days")
	}
	if c.ReminderHours < 1 || c.ReminderHours > 720 {
		return errors.New("reminders must be 1 to 720 hours apart")
	}
	if c.CheckHours < 0 || c.CheckHours > 168 {
		return errors.New("the scheduled check must be 0 (off) to 168 hours apart")
	}
	if c.Webhook.URL != "" {
		u, err := url.Parse(c.Webhook.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || len(c.Webhook.URL) > 2000 {
			return errors.New("the webhook address must be an http:// or https:// URL")
		}
	}
	if c.Webhook.Enabled && c.Webhook.URL == "" {
		return errors.New("the webhook is switched on but has no address")
	}
	if c.Syslog.Enabled || c.Syslog.Addr != "" {
		if c.Syslog.Network != "udp" && c.Syslog.Network != "tcp" {
			return errors.New("syslog must use udp or tcp")
		}
		if h, p, err := net.SplitHostPort(c.Syslog.Addr); err != nil || h == "" || !validPort(p) {
			return errors.New("the syslog address must be host:port")
		}
	}
	e := c.Email
	if e.Enabled || e.Host != "" {
		if e.Host == "" || strings.ContainsAny(e.Host, " /\r\n") || e.Port < 1 || e.Port > 65535 {
			return errors.New("email needs a server name and a port from 1 to 65535")
		}
		switch e.Security {
		case "none", "starttls", "tls":
		default:
			return errors.New("email security must be none, starttls or tls")
		}
		if e.Security == "none" && e.User != "" && !isLoopback(e.Host) {
			return errors.New("a mail login is only sent over starttls or tls")
		}
		if _, err := mail.ParseAddress(e.From); err != nil || strings.ContainsAny(e.From, "\r\n") {
			return errors.New("the From address is not valid")
		}
		if len(e.To) == 0 || len(e.To) > 10 {
			return errors.New("email needs one to ten recipients")
		}
		for _, t := range e.To {
			if a, err := mail.ParseAddress(t); err != nil || strings.ContainsAny(t, "\r\n") || a.Address == "" {
				return fmt.Errorf("the recipient %q is not valid", t)
			}
		}
		if strings.ContainsAny(e.User, "\r\n") || len(e.User) > 256 || len(e.Password) > 1024 {
			return errors.New("the mail login is not valid")
		}
	}
	return nil
}

func validPort(p string) bool { n, err := strconv.Atoi(p); return err == nil && n >= 1 && n <= 65535 }

func isLoopback(h string) bool {
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// Config returns the current settings, secrets included: callers that show it must use Redact.
func (m *Manager) Config() Config {
	m.mu.Lock()
	defer m.mu.Unlock()
	c := m.cfg
	c.Off = map[string]bool{}
	for k, v := range m.cfg.Off {
		c.Off[k] = v
	}
	c.Email.To = append([]string(nil), m.cfg.Email.To...)
	return c
}

// SetConfig validates and saves a configuration.
func (m *Manager) SetConfig(c Config) error {
	if err := c.Validate(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := writeAtomic(filepath.Join(m.dir, "notify.json"), c); err != nil {
		return err
	}
	m.cfg = c
	return nil
}

// Message is what a channel is given.
type Message struct {
	Event string // new, reminder, resolved or test
	Alert Alert
	Host  string
	Time  time.Time
}

func (msg Message) subject() string {
	t := msg.Alert.Title
	switch msg.Event {
	case "resolved":
		t = "Resolved: " + t
	case "reminder":
		t = "Reminder: " + t
	case "test":
		t = "Test message"
	}
	return "[f5-cert-push] " + oneLine(t)
}

func (msg Message) body() string {
	var b strings.Builder
	a := msg.Alert
	fmt.Fprintf(&b, "%s\n", oneLine(a.Title))
	if a.Detail != "" {
		fmt.Fprintf(&b, "\n%s\n", a.Detail)
	}
	if a.Hint != "" {
		fmt.Fprintf(&b, "\nWhat to do: %s\n", a.Hint)
	}
	fmt.Fprintf(&b, "\nEvent: %s   Severity: %s   Since: %s\nHost: %s\n", msg.Event, a.Severity, a.First.Format(time.RFC3339), msg.Host)
	return b.String()
}

func oneLine(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == 0 {
			return ' '
		}
		return r
	}, s)
}

// dispatchLocked queues messages for the worker; a slow server never holds the lock or the request that raised
// the alert. A full queue (256 waiting) drops the message: the alert is still in the list.
func (m *Manager) dispatchLocked(msgs []Message) {
	if m.closed {
		return
	}
	for _, msg := range msgs {
		select {
		case m.queue <- msg:
		default:
		}
	}
}

// deliver sends one message to every channel that is on, and records how each went.
func (m *Manager) deliver(msg Message) {
	m.mu.Lock()
	cfg := m.cfg
	m.mu.Unlock()
	for _, ch := range []string{"webhook", "syslog", "email"} {
		var on bool
		switch ch {
		case "webhook":
			on = cfg.Webhook.Enabled
		case "syslog":
			on = cfg.Syslog.Enabled
		case "email":
			on = cfg.Email.Enabled
		}
		if on {
			m.record(ch, sendTo(ch, cfg, msg))
		}
	}
}

func (m *Manager) record(ch string, err error) {
	st := ChannelStatus{When: m.now().UTC()}
	if err != nil {
		st.Err = err.Error()
	}
	m.mu.Lock()
	m.status[ch] = st
	m.mu.Unlock()
}

// Test sends a test message to one channel now (even when it is switched off) and returns how it went.
func (m *Manager) Test(ch string) error {
	cfg := m.Config()
	now := m.now().UTC()
	msg := Message{Event: "test", Host: m.host, Time: now, Alert: Alert{
		Key: "test", Kind: "test", Severity: Info, Title: "Test message",
		Detail: "This is a test from the f5-cert-push web interface. Nothing is wrong.", First: now, Last: now}}
	err := sendTo(ch, cfg, msg)
	m.record(ch, err)
	return err
}

func sendTo(ch string, cfg Config, msg Message) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	switch ch {
	case "webhook":
		return sendWebhook(ctx, cfg.Webhook, msg)
	case "syslog":
		return sendSyslog(cfg.Syslog, msg)
	case "email":
		return sendEmail(ctx, cfg.Email, msg)
	}
	return errors.New("unknown channel")
}

// ---- webhook ---------------------------------------------------------------

func sendWebhook(ctx context.Context, w WebhookConfig, msg Message) error {
	if w.URL == "" {
		return errors.New("no webhook address is set")
	}
	a := msg.Alert
	doc := map[string]any{
		"text":     msg.subject() + "\n" + msg.body(), // chat tools such as Slack and Teams show "text"
		"event":    msg.Event,
		"severity": a.Severity,
		"kind":     a.Kind,
		"key":      a.Key,
		"title":    a.Title,
		"detail":   a.Detail,
		"hint":     a.Hint,
		"since":    a.First.Format(time.RFC3339),
		"host":     msg.Host,
		"time":     msg.Time.Format(time.RFC3339),
	}
	b, _ := json.Marshal(doc)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.URL, strings.NewReader(string(b)))
	if err != nil {
		return errors.New("the webhook address is not valid")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "f5-cert-push-gui")
	cl := &http.Client{Timeout: 15 * time.Second,
		// an answer that redirects is taken as it is: the address the manager typed is the only one used
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := cl.Do(req)
	if err != nil {
		// the error text of net/http repeats the URL, which is a secret
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return fmt.Errorf("the webhook could not be reached: %v", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("the webhook answered %d", resp.StatusCode)
	}
	return nil
}

// ---- syslog ----------------------------------------------------------------

func sendSyslog(s SyslogConfig, msg Message) error {
	if s.Addr == "" {
		return errors.New("no syslog address is set")
	}
	netw := s.Network
	if netw != "tcp" {
		netw = "udp"
	}
	conn, err := net.DialTimeout(netw, s.Addr, 10*time.Second)
	if err != nil {
		return fmt.Errorf("syslog could not be reached: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	_, err = conn.Write([]byte(syslogLine(msg)))
	return err
}

// syslogLine is an RFC 5424 message, facility local0; a TCP receiver gets the newline as its frame end.
func syslogLine(msg Message) string {
	sev := 6
	switch msg.Alert.Severity {
	case Critical:
		sev = 2
	case High:
		sev = 3
	case Warn:
		sev = 4
	}
	host := oneLine(msg.Host)
	if host == "" || strings.ContainsRune(host, ' ') {
		host = "-"
	}
	text := oneLine(msg.Event + ": " + msg.Alert.Title)
	if msg.Alert.Detail != "" {
		text += " - " + oneLine(msg.Alert.Detail)
	}
	if len(text) > 1000 {
		text = strings.ToValidUTF8(text[:1000], "") + "..."
	}
	return fmt.Sprintf("<%d>1 %s %s f5-cert-push-gui - %s - %s\n", 16*8+sev, msg.Time.UTC().Format(time.RFC3339), host, oneLine(msg.Alert.Kind), text)
}

// ---- email -----------------------------------------------------------------

func sendEmail(ctx context.Context, e EmailConfig, msg Message) error {
	if e.Host == "" || len(e.To) == 0 {
		return errors.New("email is not set up")
	}
	addr := net.JoinHostPort(e.Host, strconv.Itoa(e.Port))
	d := net.Dialer{Timeout: 15 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("the mail server could not be reached: %v", err)
	}
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	tcfg := &tls.Config{ServerName: e.Host, MinVersion: tls.VersionTLS12}
	if e.Security == "tls" {
		conn = tls.Client(conn, tcfg)
	}
	c, err := smtp.NewClient(conn, e.Host)
	if err != nil {
		conn.Close()
		return fmt.Errorf("the mail server did not greet us: %v", err)
	}
	defer c.Close()
	if e.Security == "starttls" {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return errors.New("the mail server does not offer STARTTLS")
		}
		if err := c.StartTLS(tcfg); err != nil {
			return fmt.Errorf("STARTTLS failed: %v", err)
		}
	}
	if e.User != "" {
		// PlainAuth refuses to send the password over an unencrypted link to anything but this machine
		if err := c.Auth(smtp.PlainAuth("", e.User, e.Password, e.Host)); err != nil {
			return fmt.Errorf("the mail login was refused: %v", err)
		}
	}
	from, err := mail.ParseAddress(e.From)
	if err != nil {
		return errors.New("the From address is not valid")
	}
	if err := c.Mail(from.Address); err != nil {
		return err
	}
	var hdrTo []string
	for _, t := range e.To {
		a, err := mail.ParseAddress(t)
		if err != nil {
			return fmt.Errorf("the recipient %q is not valid", t)
		}
		if err := c.Rcpt(a.Address); err != nil {
			return fmt.Errorf("the recipient %s was refused: %v", a.Address, err)
		}
		hdrTo = append(hdrTo, a.String())
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	host, _ := os.Hostname()
	if host == "" || strings.ContainsAny(host, " \r\n<>") {
		host = "localhost"
	}
	body := strings.ReplaceAll(strings.ReplaceAll(msg.body(), "\r\n", "\n"), "\n", "\r\n")
	hdr := "From: " + from.String() + "\r\n" +
		"To: " + strings.Join(hdrTo, ", ") + "\r\n" +
		"Subject: " + mime.QEncoding.Encode("utf-8", msg.subject()) + "\r\n" +
		"Date: " + msg.Time.Format(time.RFC1123Z) + "\r\n" +
		"Message-ID: <" + newID() + "@" + host + ">\r\n" +
		"MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n" +
		"Auto-Submitted: auto-generated\r\n\r\n"
	if _, err := io.WriteString(w, hdr+body); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}
