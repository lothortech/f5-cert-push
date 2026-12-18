// Package notify keeps the list of things that need attention (failed deployments, out-of-date or unreachable
// BIG-IPs, certificates close to expiry, security events) and sends them to the channels the manager switched on.
//
// A condition is one alert however often it is seen: it is sent once when it starts, then a reminder every
// ReminderHours while it lasts, and a "resolved" message when it clears. A reminder replaces the previous
// alert, so the list and the banner never pile up (the history keeps the old ones).
package notify

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// Severity, most serious first.
const (
	Critical = "critical"
	High     = "high"
	Warn     = "warn"
	Info     = "info"
)

func rank(s string) int {
	switch s {
	case Critical:
		return 4
	case High:
		return 3
	case Warn:
		return 2
	}
	return 1
}

// Kinds of alert; the manager can switch each rule off.
const (
	KindDeploy      = "deploy"      // a deployment failed, was rolled back, ended CRITICAL, or a BIG-IP lock is held
	KindOutdated    = "outdated"    // a BIG-IP does not serve the current certificate
	KindUnreachable = "unreachable" // a BIG-IP or the tool could not be checked
	KindSync        = "sync"        // a pair that is not In Sync
	KindExpiry      = "expiry"      // a certificate close to expiry
	KindUpload      = "upload"      // an upload rejected by f5-cert-install.sh
	KindSecurity    = "security"    // a lockout, or a sign-in from a new address
)

// Kinds lists every rule, for the settings page.
var Kinds = []struct{ Kind, Label string }{
	{KindDeploy, "A deployment failed, was rolled back or ended CRITICAL"},
	{KindOutdated, "A BIG-IP is out of date at the scheduled check"},
	{KindUnreachable, "A BIG-IP or the check itself could not be reached or run"},
	{KindSync, "A pair is not In Sync"},
	{KindExpiry, "A certificate is close to expiry"},
	{KindUpload, "An uploaded certificate was rejected"},
	{KindSecurity, "An account was locked out, or someone signed in from a new address"},
}

// Cond is a condition that is true now. Key identifies it across checks.
type Cond struct {
	Key      string
	Kind     string
	Severity string
	Title    string
	Detail   string
	Hint     string // what to do next
	OneShot  bool   // an event: raised once, never reminded or resolved; it stays until acknowledged
}

// Alert is a condition as the list shows it.
type Alert struct {
	ID        string    `json:"id"`
	Key       string    `json:"key"`
	Scope     string    `json:"scope"`
	Kind      string    `json:"kind"`
	Severity  string    `json:"severity"`
	Title     string    `json:"title"`
	Detail    string    `json:"detail"`
	Hint      string    `json:"hint"`
	OneShot   bool      `json:"one_shot,omitempty"`
	First     time.Time `json:"first"`
	Last      time.Time `json:"last"`
	Notified  time.Time `json:"notified"`
	Reminders int       `json:"reminders"`
	Acked     bool      `json:"acked"`
	AckedBy   string    `json:"acked_by,omitempty"`
	AckedAt   time.Time `json:"acked_at,omitempty"`
	Resolved  time.Time `json:"resolved,omitempty"`
}

type state struct {
	Active  []Alert `json:"active"`
	History []Alert `json:"history"`
}

const (
	maxActive  = 300
	maxHistory = 500
)

// Manager is safe for concurrent use.
type Manager struct {
	mu     sync.Mutex
	dir    string
	st     state
	cfg    Config
	now    func() time.Time
	host   string
	send   func(Message) // delivers one message; replaced in tests
	status map[string]ChannelStatus
	queue  chan Message // delivered in order by one worker, so a "resolved" never overtakes its "new"
	closed bool
	worker sync.WaitGroup
}

// ChannelStatus is how the last delivery to a channel went.
type ChannelStatus struct {
	When time.Time
	Err  string
}

// Open reads the alert list and the settings from dir (both 0600); missing files are an empty start.
func Open(dir string) (*Manager, error) {
	m := &Manager{dir: dir, now: time.Now, status: map[string]ChannelStatus{}, cfg: DefaultConfig()}
	m.host, _ = os.Hostname()
	if b, err := os.ReadFile(filepath.Join(dir, "alerts.json")); err == nil {
		_ = json.Unmarshal(b, &m.st)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "notify.json")); err == nil {
		c := DefaultConfig()
		if json.Unmarshal(b, &c) == nil {
			m.cfg = c
		}
	}
	m.send = m.deliver
	m.queue = make(chan Message, 256)
	m.worker.Add(1)
	go func() {
		defer m.worker.Done()
		for msg := range m.queue {
			m.send(msg)
		}
	}()
	return m, nil
}

// Close sends what is still queued and stops the worker; later alerts are listed but not sent.
func (m *Manager) Close() {
	m.mu.Lock()
	if !m.closed {
		m.closed = true
		close(m.queue)
	}
	m.mu.Unlock()
	m.worker.Wait()
}

func newID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func writeAtomic(path string, v any) error {
	b, err := json.MarshalIndent(v, "", " ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (m *Manager) saveLocked() { _ = writeAtomic(filepath.Join(m.dir, "alerts.json"), m.st) }

func (m *Manager) retire(a Alert, by string) {
	a.Resolved = m.now().UTC()
	if !a.Acked {
		a.Acked, a.AckedBy, a.AckedAt = true, by, a.Resolved
	}
	m.st.History = append(m.st.History, a)
	if n := len(m.st.History); n > maxHistory {
		m.st.History = append([]Alert(nil), m.st.History[n-maxHistory:]...)
	}
}

func (m *Manager) kindOn(kind string) bool { return !m.cfg.Off[kind] }

// Update says which conditions of one source (scope) are true now. A condition seen for the first time is
// raised and sent; one seen before is kept and reminded when due; a condition of this scope that is no
// longer true is resolved.
func (m *Manager) Update(scope string, conds []Cond) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now().UTC()
	want := map[string]Cond{}
	for _, c := range conds {
		if c.Key != "" && m.kindOn(c.Kind) {
			want[c.Key] = c
		}
	}
	var out []Message
	var keep []Alert
	seen := map[string]bool{}
	for _, a := range m.st.Active {
		if a.Scope != scope || a.OneShot {
			keep = append(keep, a)
			continue
		}
		c, still := want[a.Key]
		if !still {
			m.retire(a, "resolved")
			out = append(out, Message{Event: "resolved", Alert: a, Host: m.host, Time: now})
			continue
		}
		seen[a.Key] = true
		a.Last, a.Severity, a.Title, a.Detail, a.Hint = now, c.Severity, c.Title, c.Detail, c.Hint
		if now.Sub(a.Notified) >= m.cfg.reminder() {
			old := a
			m.retire(old, "replaced by a reminder")
			a.ID, a.Acked, a.AckedBy, a.AckedAt = newID(), false, "", time.Time{}
			a.Notified, a.Reminders = now, a.Reminders+1
			out = append(out, Message{Event: "reminder", Alert: a, Host: m.host, Time: now})
		}
		keep = append(keep, a)
	}
	for _, c := range conds {
		if c.Key == "" || seen[c.Key] || !m.kindOn(c.Kind) {
			continue
		}
		seen[c.Key] = true
		a := Alert{ID: newID(), Key: c.Key, Scope: scope, Kind: c.Kind, Severity: c.Severity, Title: c.Title,
			Detail: c.Detail, Hint: c.Hint, First: now, Last: now, Notified: now}
		keep = append(keep, a)
		out = append(out, Message{Event: "new", Alert: a, Host: m.host, Time: now})
	}
	m.st.Active = capActive(keep)
	m.saveLocked()
	m.dispatchLocked(out)
}

// Raise records an event (a lockout, a sign-in from a new address). It is listed until acknowledged and
// sent once. The same key within a day is not raised again.
func (m *Manager) Raise(c Cond) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if c.Key == "" || !m.kindOn(c.Kind) {
		return
	}
	now := m.now().UTC()
	for _, a := range m.st.Active {
		if a.Key == c.Key && now.Sub(a.First) < 24*time.Hour {
			return
		}
	}
	a := Alert{ID: newID(), Key: c.Key, Scope: "event", Kind: c.Kind, Severity: c.Severity, Title: c.Title,
		Detail: c.Detail, Hint: c.Hint, OneShot: true, First: now, Last: now, Notified: now}
	m.st.Active = capActive(append(m.st.Active, a))
	m.saveLocked()
	m.dispatchLocked([]Message{{Event: "new", Alert: a, Host: m.host, Time: now}})
}

// capActive drops the oldest acknowledged entries first when the list grows past its limit.
func capActive(l []Alert) []Alert {
	if len(l) <= maxActive {
		return l
	}
	sort.SliceStable(l, func(i, j int) bool { return l[i].Acked && !l[j].Acked })
	return append([]Alert(nil), l[len(l)-maxActive:]...)
}

// Ack acknowledges one alert; an event leaves the list, a condition stays until it clears.
func (m *Manager) Ack(id, user string, sec bool) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i, a := range m.st.Active {
		if a.ID != id || !visible(a, sec) {
			continue
		}
		if a.Acked {
			return true
		}
		a.Acked, a.AckedBy, a.AckedAt = true, user, m.now().UTC()
		if a.OneShot {
			m.st.Active = append(m.st.Active[:i:i], m.st.Active[i+1:]...)
			m.retire(a, user)
		} else {
			m.st.Active[i] = a
		}
		m.saveLocked()
		return true
	}
	return false
}

// AckAll acknowledges everything that is listed and returns how many it changed.
func (m *Manager) AckAll(user string, sec bool) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	var keep []Alert
	for _, a := range m.st.Active {
		if a.Acked || !visible(a, sec) {
			keep = append(keep, a)
			continue
		}
		n++
		a.Acked, a.AckedBy, a.AckedAt = true, user, m.now().UTC()
		if a.OneShot {
			m.retire(a, user)
			continue
		}
		keep = append(keep, a)
	}
	m.st.Active = keep
	if n > 0 {
		m.saveLocked()
	}
	return n
}

// visible: security events (lockouts, sign-in addresses) are for the roles that manage accounts; the others
// neither see them nor count them in the banner.
func visible(a Alert, sec bool) bool { return sec || a.Kind != KindSecurity }

func sorted(l []Alert, sec bool) []Alert {
	var out []Alert
	for _, a := range l {
		if visible(a, sec) {
			out = append(out, a)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Acked != out[j].Acked {
			return !out[i].Acked
		}
		if ri, rj := rank(out[i].Severity), rank(out[j].Severity); ri != rj {
			return ri > rj
		}
		return out[i].First.After(out[j].First)
	})
	return out
}

// Active is the list: unacknowledged first, most serious first.
func (m *Manager) Active(sec bool) []Alert {
	m.mu.Lock()
	defer m.mu.Unlock()
	return sorted(m.st.Active, sec)
}

// History is what was resolved or replaced, newest first.
func (m *Manager) History(n int, sec bool) []Alert {
	m.mu.Lock()
	defer m.mu.Unlock()
	h := m.st.History
	out := make([]Alert, 0, n)
	for i := len(h) - 1; i >= 0 && len(out) < n; i-- {
		if visible(h[i], sec) {
			out = append(out, h[i])
		}
	}
	return out
}

// Unacked counts what the banner shows, and the most serious severity among it.
func (m *Manager) Unacked(sec bool) (int, string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n, worst := 0, ""
	for _, a := range m.st.Active {
		if a.Acked || !visible(a, sec) {
			continue
		}
		n++
		if worst == "" || rank(a.Severity) > rank(worst) {
			worst = a.Severity
		}
	}
	return n, worst
}

// Statuses reports how the last delivery to each channel went.
func (m *Manager) Statuses() map[string]ChannelStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string]ChannelStatus, len(m.status))
	for k, v := range m.status {
		out[k] = v
	}
	return out
}
