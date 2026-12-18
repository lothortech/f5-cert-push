package web

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/lothortech/f5-cert-push/gui/internal/settings"
)

type addrKey struct{}
type secureKey struct{}

// access is the part of the settings that applies while the server runs: who may connect, which proxies are
// believed, which host names are ours. (The listen address and HTTPS certificate need a restart.)
type access struct {
	mu      sync.RWMutex
	remote  bool // the allow list applies
	allow   []netip.Prefix
	proxies []netip.Prefix
	hosts   []string
	direct  bool // this server itself speaks HTTPS
}

func (a *access) publicHosts() []string {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.hosts
}

// ApplySettings puts the live parts of the settings in force. tlsDirect says this server speaks HTTPS itself.
func (s *Server) ApplySettings(st settings.Settings, tlsDirect bool) error {
	allow, err := settings.ParseNets(st.Allow)
	if err != nil {
		return err
	}
	proxies, err := settings.ParseNets(st.TrustedProxies)
	if err != nil {
		return err
	}
	s.acc.mu.Lock()
	s.acc.remote, s.acc.allow, s.acc.proxies = st.Remote(), allow, proxies
	s.acc.hosts = append([]string(nil), st.PublicHosts...)
	if h, _, err := net.SplitHostPort(st.Listen); err == nil && h != "" {
		s.acc.hosts = append(s.acc.hosts, h) // reached by its own address
	}
	s.acc.direct = tlsDirect
	s.acc.mu.Unlock()
	s.sessions.setLifetimes(time.Duration(st.IdleMinutes)*time.Minute, time.Duration(st.MaxHours)*time.Hour)
	return nil
}

func addrOf(hostport string) (netip.Addr, bool) {
	h := hostport
	if x, _, err := net.SplitHostPort(hostport); err == nil {
		h = x
	}
	a, err := netip.ParseAddr(strings.Trim(h, "[]"))
	if err != nil {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}

// Permit is for the listener: may this connecting address talk to us at all? It is the cheap early check,
// before any TLS handshake. A proxy is let through here; the real client is judged once the request is read.
func (s *Server) Permit(remote net.Addr) bool {
	s.acc.mu.RLock()
	defer s.acc.mu.RUnlock()
	if !s.acc.remote {
		return true
	}
	a, ok := addrOf(remote.String())
	if !ok {
		return false
	}
	return a.IsLoopback() || settings.Contains(s.acc.allow, a) || settings.Contains(s.acc.proxies, a)
}

// who works out the real client address and whether the request arrived over HTTPS.
func (s *Server) who(r *http.Request) (string, bool) {
	s.acc.mu.RLock()
	defer s.acc.mu.RUnlock()
	peer := r.RemoteAddr
	if h, _, err := net.SplitHostPort(peer); err == nil {
		peer = h
	}
	secure := s.Secure || s.acc.direct || r.TLS != nil
	pa, ok := addrOf(peer)
	if !ok || !settings.Contains(s.acc.proxies, pa) {
		return peer, secure
	}
	// the peer is a proxy we were told to believe: the client is the right-most address in X-Forwarded-For
	// that is not itself one of our proxies
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https") {
		secure = true
	}
	parts := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(parts) - 1; i >= 0; i-- {
		p := strings.TrimSpace(parts[i])
		if p == "" {
			continue
		}
		a, ok := addrOf(p)
		if !ok {
			return peer, secure // junk from the proxy: do not guess, judge the proxy itself
		}
		if settings.Contains(s.acc.proxies, a) {
			continue
		}
		return a.String(), secure
	}
	return peer, secure
}

// gate is the outermost handler: it fixes who is asking and drops anyone not allowed, with no page and no hint.
func (s *Server) gate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		addr, secure := s.who(r)
		s.acc.mu.RLock()
		remote, allow := s.acc.remote, s.acc.allow
		s.acc.mu.RUnlock()
		if remote {
			a, ok := addrOf(addr)
			if !ok || !(a.IsLoopback() || settings.Contains(allow, a)) {
				s.audit.log("source.refused", "", addr, "not an allowed source")
				panic(http.ErrAbortHandler) // closes the connection without a word
			}
		}
		ctx := context.WithValue(r.Context(), addrKey{}, addr)
		ctx = context.WithValue(ctx, secureKey{}, secure)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *Server) isSecure(r *http.Request) bool {
	if v, ok := r.Context().Value(secureKey{}).(bool); ok {
		return v
	}
	return s.Secure
}

// PermitListener wraps a listener so a connection from a source that is not allowed is closed at once,
// before any TLS handshake or request.
type PermitListener struct {
	net.Listener
	S *Server
}

func (l PermitListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if l.S.Permit(c.RemoteAddr()) {
			return c, nil
		}
		c.Close()
	}
}
