package web

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"sync"
	"time"

	"github.com/lothortech/f5-cert-push/gui/internal/users"
)

const (
	idleTimeout     = 30 * time.Minute
	absoluteTimeout = 12 * time.Hour
	cookieName      = "f5gui"
)

type session struct {
	User     string
	Role     users.Role
	CSRF     string
	Addr     string
	HashTag  string // fingerprint of the password hash the session was made with: a changed password ends it
	Created  time.Time
	LastSeen time.Time
}

// sessionStore keeps sessions in memory, keyed by the hash of the cookie value (so a memory dump does not
// hand out working cookies). A restart signs everyone out.
type sessionStore struct {
	mu   sync.Mutex
	m    map[string]*session
	idle time.Duration
	abs  time.Duration
}

func (s *sessionStore) setLifetimes(idle, abs time.Duration) {
	s.mu.Lock()
	s.idle, s.abs = idle, abs
	s.mu.Unlock()
}

func newSessionStore() *sessionStore {
	return &sessionStore{m: map[string]*session{}, idle: idleTimeout, abs: absoluteTimeout}
}

func hashToken(t string) string { h := sha256.Sum256([]byte(t)); return hex.EncodeToString(h[:]) }

func randToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// create returns the cookie value for a new session.
func (s *sessionStore) create(user string, role users.Role, addr, hashTag string, now time.Time) (string, *session) {
	tok := randToken()
	ss := &session{User: user, Role: role, CSRF: randToken(), Addr: addr, HashTag: hashTag, Created: now, LastSeen: now}
	s.mu.Lock()
	s.m[hashToken(tok)] = ss
	s.mu.Unlock()
	return tok, ss
}

func (s *sessionStore) get(tok string, now time.Time) *session {
	if tok == "" {
		return nil
	}
	k := hashToken(tok)
	s.mu.Lock()
	defer s.mu.Unlock()
	ss, ok := s.m[k]
	if !ok {
		return nil
	}
	if now.Sub(ss.LastSeen) > s.idle || now.Sub(ss.Created) > s.abs {
		delete(s.m, k)
		return nil
	}
	ss.LastSeen = now
	cp := *ss
	return &cp
}

func (s *sessionStore) destroy(tok string) {
	s.mu.Lock()
	delete(s.m, hashToken(tok))
	s.mu.Unlock()
}

// destroyUser ends every session of a user (a removed account, a changed password).
func (s *sessionStore) destroyUser(name string) {
	s.mu.Lock()
	for k, v := range s.m {
		if v.User == name {
			delete(s.m, k)
		}
	}
	s.mu.Unlock()
}

// hashTag is a short fingerprint of an account's password hash.
func hashTag(hash string) string { return hashToken(hash)[:16] }

func csrfEqual(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

// addrLimiter slows a guessing client down: after too many failed sign-ins from one address in a window,
// that address is refused for the rest of the window, whatever user name it tries.
type addrLimiter struct {
	mu    sync.Mutex
	fails map[string][]time.Time
}

const (
	limitWindow = 10 * time.Minute
	limitMax    = 20
)

func newLimiter() *addrLimiter { return &addrLimiter{fails: map[string][]time.Time{}} }

func (l *addrLimiter) prune(addr string, now time.Time) []time.Time {
	var keep []time.Time
	for _, t := range l.fails[addr] {
		if now.Sub(t) < limitWindow {
			keep = append(keep, t)
		}
	}
	if len(keep) == 0 {
		delete(l.fails, addr)
	} else {
		l.fails[addr] = keep
	}
	return keep
}

// allow records an attempt from addr and reports whether it may go on. The attempt is counted before the
// password is checked, so a burst of parallel requests cannot all pass a limit they are about to reach.
func (l *addrLimiter) allow(addr string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.prune(addr, now)) >= limitMax {
		return false
	}
	l.fails[addr] = append(l.fails[addr], now)
	return true
}

// forgive takes back the newest attempt of addr (a successful sign-in is not a failure).
func (l *addrLimiter) forgive(addr string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if n := len(l.fails[addr]); n > 0 {
		l.fails[addr] = l.fails[addr][:n-1]
	}
}
