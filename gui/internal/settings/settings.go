// Package settings holds what the manager can change about how the GUI is reached: the address and port,
// the networks allowed to connect, HTTPS, the reverse proxies it believes, and the session lifetimes. It lives
// in DATA/settings.json (0600), is written atomically, and is checked as a whole before it is saved.
package settings

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

const (
	DefaultListen = "127.0.0.1:9446"
	DefaultPort   = 9446
)

// TLS modes.
const (
	TLSOff        = "off"         // plain HTTP: loopback only
	TLSSelfSigned = "self-signed" // made on first start, its fingerprint shown to compare
	TLSCustom     = "custom"      // a certificate and key you give it
)

type Settings struct {
	Listen         string   `json:"listen"` // host:port
	Allow          []string `json:"allow"`  // IPs and CIDR networks allowed to connect (required when not loopback)
	TLS            string   `json:"tls"`
	CertFile       string   `json:"cert_file,omitempty"`
	KeyFile        string   `json:"key_file,omitempty"`
	TrustedProxies []string `json:"trusted_proxies,omitempty"`
	PublicHosts    []string `json:"public_hosts,omitempty"`
	IdleMinutes    int      `json:"idle_minutes"`
	MaxHours       int      `json:"max_hours"`
	// Lab shows the training-lab pages, which build lab-* objects on a BIG-IP pair. Off unless turned on.
	Lab bool `json:"lab,omitempty"`
}

// Default is the starting point: loopback only, plain HTTP, 30 minutes idle, 12 hours at most.
func Default() Settings {
	return Settings{Listen: DefaultListen, TLS: TLSOff, IdleMinutes: 30, MaxHours: 12}
}

var hostRx = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)

// Load reads path; a missing file is the default.
func Load(path string) (Settings, error) {
	s := Default()
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	if err := json.Unmarshal(b, &s); err != nil {
		return Default(), fmt.Errorf("%s: %w", path, err)
	}
	if s.IdleMinutes == 0 {
		s.IdleMinutes = 30
	}
	if s.MaxHours == 0 {
		s.MaxHours = 12
	}
	if s.TLS == "" {
		s.TLS = TLSOff
	}
	if s.Listen == "" {
		s.Listen = DefaultListen
	}
	return s, nil
}

// Save checks and writes the settings atomically (mode 0600).
func Save(path string, s Settings) error {
	if err := s.Validate(); err != nil {
		return err
	}
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".settings-")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(append(b, '\n')); err != nil {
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

// ParseNets turns lines of IPs and CIDR networks into prefixes. A bare address is a /32 (/128).
func ParseNets(items []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, it := range items {
		it = strings.TrimSpace(it)
		if it == "" {
			continue
		}
		if p, err := netip.ParsePrefix(it); err == nil {
			out = append(out, p.Masked())
			continue
		}
		a, err := netip.ParseAddr(it)
		if err != nil {
			return nil, fmt.Errorf("%q is not an IP address or a network like 198.51.100.0/24", it)
		}
		out = append(out, netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()))
	}
	return out, nil
}

// Contains reports whether the address is in any of the prefixes.
func Contains(nets []netip.Prefix, addr netip.Addr) bool {
	addr = addr.Unmap()
	for _, n := range nets {
		if n.Contains(addr) {
			return true
		}
	}
	return false
}

// IsLoopbackListen says whether the listen address is only reachable from this machine.
func IsLoopbackListen(listen string) bool {
	h, _, err := net.SplitHostPort(listen)
	if err != nil {
		return false
	}
	if strings.EqualFold(h, "localhost") {
		return true
	}
	a, err := netip.ParseAddr(h)
	return err == nil && a.IsLoopback()
}

// Remote reports whether the GUI listens beyond this machine.
func (s Settings) Remote() bool { return !IsLoopbackListen(s.Listen) }

// Validate checks every field and the rules between them: reaching the GUI from elsewhere needs at least one
// allowed source and HTTPS; plain HTTP is for loopback only.
func (s Settings) Validate() error {
	h, p, err := net.SplitHostPort(s.Listen)
	if err != nil {
		return fmt.Errorf("the listen address %q must be ADDRESS:PORT", s.Listen)
	}
	if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("the port %q is not between 1 and 65535", p)
	}
	if h != "" && !strings.EqualFold(h, "localhost") {
		if _, err := netip.ParseAddr(h); err != nil {
			return fmt.Errorf("the listen address %q must be an IP address (or localhost): a name could resolve to more than you mean", h)
		}
	}
	if h == "" {
		return errors.New("name the address to listen on (for example 192.0.2.10), not all of them")
	}
	if a, err := netip.ParseAddr(h); err == nil && a.IsUnspecified() {
		return errors.New("name the address to listen on (for example 192.0.2.10), not 0.0.0.0 or ::")
	}
	nets, err := ParseNets(s.Allow)
	if err != nil {
		return fmt.Errorf("allowed sources: %w", err)
	}
	for _, n := range nets {
		if n.Bits() == 0 {
			return errors.New("allowed sources: a network that matches every address (/0) is not a limit")
		}
	}
	if _, err := ParseNets(s.TrustedProxies); err != nil {
		return fmt.Errorf("trusted proxies: %w", err)
	}
	for _, ph := range s.PublicHosts {
		if !hostRx.MatchString(ph) {
			return fmt.Errorf("public host name %q is not a host name", ph)
		}
	}
	switch s.TLS {
	case TLSOff, TLSSelfSigned:
	case TLSCustom:
		if s.CertFile == "" || s.KeyFile == "" || !isAbs(s.CertFile) || !isAbs(s.KeyFile) {
			return errors.New("HTTPS with your own certificate needs the full paths of the certificate and key files")
		}
	default:
		return fmt.Errorf("unknown HTTPS mode %q", s.TLS)
	}
	if s.Remote() {
		if len(nets) == 0 {
			return errors.New("reaching the GUI from other machines needs at least one allowed source (an address or a network)")
		}
		if s.TLS == TLSOff {
			return errors.New("reaching the GUI from other machines needs HTTPS: plain HTTP is for this machine only")
		}
	}
	if s.IdleMinutes < 5 || s.IdleMinutes > 24*60 {
		return errors.New("the idle timeout is between 5 minutes and 24 hours")
	}
	if s.MaxHours < 1 || s.MaxHours > 72 {
		return errors.New("the longest session is between 1 and 72 hours")
	}
	if s.IdleMinutes > s.MaxHours*60 {
		return errors.New("the idle timeout cannot be longer than the longest session")
	}
	return nil
}

// isAbs accepts a POSIX absolute path on every platform (the GUI runs on Linux; tests may not).
func isAbs(p string) bool { return strings.HasPrefix(p, "/") || filepath.IsAbs(p) }
