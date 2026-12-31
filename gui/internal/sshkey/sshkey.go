// Package sshkey makes the tool's SSH key, puts its public half on a BIG-IP, pins the BIG-IP's host key and
// tests the login. It speaks SSH itself (golang.org/x/crypto/ssh) so that a password, when one is used, is
// held in memory for one login and never reaches a command line, an environment or a file.
package sshkey

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

var nameRx = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)

// ValidName is a key's file name: lower case letters, digits, dash and underscore.
func ValidName(s string) bool { return nameRx.MatchString(s) }

// Key is a key pair the tool can use. Only the public half is ever read back.
type Key struct {
	Name        string
	Path        string // the private key file (never read by this package after it is made)
	Type        string // ssh-ed25519, ecdsa-sha2-nistp256
	Fingerprint string // SHA256:...
	Comment     string
	Line        string // the authorized_keys line
}

var commentBad = regexp.MustCompile(`[^A-Za-z0-9@._-]`)

// Comment is a safe label for a key: it ends up inside a shell command on the BIG-IP.
func Comment(s string) string {
	s = commentBad.ReplaceAllString(s, "-")
	if len(s) > 60 {
		s = s[:60]
	}
	if s == "" {
		s = "f5-cert-push"
	}
	return s
}

// Generate makes a new key pair in dir (created 0700): NAME (private, 0600) and NAME.pub. It never
// overwrites an existing key. typ is "ed25519" or "ecdsa".
func Generate(dir, name, typ, comment string) (*Key, error) {
	if !ValidName(name) {
		return nil, errors.New("a key name uses lower case letters, digits, - and _ (up to 32)")
	}
	comment = Comment(comment)
	var priv any
	var pub ssh.PublicKey
	switch typ {
	case "ed25519":
		p, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		priv = k
		pub, err = ssh.NewPublicKey(p)
		if err != nil {
			return nil, err
		}
	case "ecdsa":
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		priv = k
		pub, err = ssh.NewPublicKey(&k.PublicKey)
		if err != nil {
			return nil, err
		}
	default:
		return nil, errors.New("the key type is ed25519 or ecdsa")
	}
	blk, err := ssh.MarshalPrivateKey(priv, comment)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, name)
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))) + " " + comment + "\n"
	// the private key first, created exclusively: an existing key is never replaced
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if os.IsExist(err) {
			return nil, fmt.Errorf("a key named %q already exists; choose another name", name)
		}
		return nil, err
	}
	if _, err := f.Write(pem.EncodeToMemory(blk)); err != nil {
		f.Close()
		os.Remove(path)
		return nil, err
	}
	if err := f.Close(); err != nil {
		os.Remove(path)
		return nil, err
	}
	if err := os.WriteFile(path+".pub", []byte(line), 0o644); err != nil {
		os.Remove(path)
		return nil, err
	}
	return Load(dir, name)
}

// Load reads a key's public half.
func Load(dir, name string) (*Key, error) {
	if !ValidName(name) {
		return nil, errors.New("not a key name")
	}
	b, err := os.ReadFile(filepath.Join(dir, name+".pub"))
	if err != nil {
		return nil, err
	}
	pub, comment, _, _, err := ssh.ParseAuthorizedKey(b)
	if err != nil {
		return nil, fmt.Errorf("%s.pub is not a public key: %w", name, err)
	}
	comment = Comment(comment)
	return &Key{Name: name, Path: filepath.Join(dir, name), Type: pub.Type(), Fingerprint: ssh.FingerprintSHA256(pub), Comment: comment,
		Line: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))) + " " + comment}, nil
}

// List gives the keys in dir that have both halves, by name.
func List(dir string) []*Key {
	ents, _ := os.ReadDir(dir)
	var out []*Key
	for _, e := range ents {
		n, ok := strings.CutSuffix(e.Name(), ".pub")
		if !ok || !ValidName(n) {
			continue
		}
		if fi, err := os.Stat(filepath.Join(dir, n)); err != nil || !fi.Mode().IsRegular() {
			continue
		}
		if k, err := Load(dir, n); err == nil {
			out = append(out, k)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// ---- host keys ----

var errCaptured = errors.New("host key captured")

// HostAddr is the form known_hosts uses: host, or [host]:port when the port is not 22.
func HostAddr(host string, port int) string {
	if port == 0 || port == 22 {
		return knownhosts.Normalize(net.JoinHostPort(host, "22"))
	}
	return knownhosts.Normalize(net.JoinHostPort(host, strconv.Itoa(port)))
}

// keyAlgos are the host key algorithms of one key type.
func keyAlgos(typ string) []string {
	if typ == ssh.KeyAlgoRSA {
		return []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA}
	}
	return []string{typ}
}

// pinnedFirst is the order in which to ask a host for its key: a type that the known_hosts file already holds
// for it first, as OpenSSH does. A BIG-IP has an RSA, an ECDSA and an ED25519 key; asking for another one than
// the pinned one would look like a changed key. nil (nothing is pinned) means the library's own order.
func pinnedFirst(file, host string, port int) []string {
	cb, err := knownhosts.New(file)
	if err != nil {
		return nil
	}
	any, err := ssh.NewPublicKey(ed25519.PublicKey(make([]byte, ed25519.PublicKeySize)))
	if err != nil {
		return nil
	}
	var ke *knownhosts.KeyError // a key nobody has: the answer lists what is pinned
	if !errors.As(cb(net.JoinHostPort(host, strconv.Itoa(port)), &net.TCPAddr{IP: net.IPv4zero, Port: port}, any), &ke) || len(ke.Want) == 0 {
		return nil
	}
	var algos []string
	add := func(l []string) {
		for _, a := range l {
			if !slices.Contains(algos, a) {
				algos = append(algos, a)
			}
		}
	}
	for _, k := range ke.Want {
		add(keyAlgos(k.Key.Type()))
	}
	add(ssh.SupportedAlgorithms().HostKeys) // the others, so that a changed key is still seen, and reported
	return algos
}

// ScanHostKey connects, reads the key the server presents, and disconnects without trying to log in. It asks
// for the key type pinned in the known_hosts file first.
func ScanHostKey(ctx context.Context, host string, port int, knownHosts string, timeout time.Duration) (ssh.PublicKey, error) {
	if port == 0 {
		port = 22
	}
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))
	var got ssh.PublicKey
	cfg := &ssh.ClientConfig{User: "f5-cert-push", Timeout: timeout, HostKeyAlgorithms: pinnedFirst(knownHosts, host, port),
		HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error { got = k; return errCaptured }}
	_, _, _, err = ssh.NewClientConn(conn, net.JoinHostPort(host, strconv.Itoa(port)), cfg)
	if got == nil {
		if err == nil {
			err = errors.New("no host key was offered")
		}
		return nil, err
	}
	return got, nil
}

// Known says what a known_hosts file holds for a host: "pinned" (this key), "changed" (a different key: a
// reinstalled BIG-IP, or someone in the way) or "unknown" (nothing).
func Known(file, host string, port int, key ssh.PublicKey) (string, error) {
	cb, err := knownhosts.New(file)
	if err != nil {
		if os.IsNotExist(err) {
			return "unknown", nil
		}
		return "", err
	}
	if port == 0 {
		port = 22
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	err = cb(addr, &net.TCPAddr{IP: net.IPv4zero, Port: port}, key)
	var ke *knownhosts.KeyError
	switch {
	case err == nil:
		return "pinned", nil
	case errors.As(err, &ke) && len(ke.Want) == 0:
		return "unknown", nil
	case errors.As(err, &ke):
		return "changed", nil
	}
	return "", err
}

// Pin appends the host key to the known_hosts file (created 0600 in a 0700 folder). It refuses a host that
// is already there under a different key: replacing one is a decision for the console, not a button.
func Pin(file, host string, port int, key ssh.PublicKey) error {
	st, err := Known(file, host, port, key)
	if err != nil {
		return err
	}
	switch st {
	case "pinned":
		return nil
	case "changed":
		return errors.New("a different host key is already pinned for this BIG-IP; if it was reinstalled, remove the old line from " + file + " at the console first")
	}
	if mayMakeFolder() {
		if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
			return err
		}
	}
	f, err := openAppend(file)
	if err != nil {
		return err
	}
	defer f.Close()
	if fi, err := f.Stat(); err == nil && fi.Size() > 0 {
		// make sure the last line ended
		if b, err := os.ReadFile(file); err == nil && len(b) > 0 && b[len(b)-1] != '\n' {
			f.WriteString("\n")
		}
	}
	_, err = f.WriteString(knownhosts.Line([]string{HostAddr(host, port)}, key) + "\n")
	return err
}

// ---- putting the key on the BIG-IP ----

// remoteInstall is run on the BIG-IP. LINE has been rebuilt from the parsed key, so it holds only the key type,
// base64 and a comment of safe characters: nothing in it can end the quotes.
const remoteInstall = `umask 077; d="$HOME/.ssh"; f="$d/authorized_keys"; mkdir -p "$d" && chmod 700 "$d" && touch "$f" && chmod 600 "$f" || { echo "failed: cannot prepare $d" >&2; exit 3; }
if grep -qxF -- 'LINE' "$f"; then echo already; else { [ -s "$f" ] && [ -n "$(tail -c1 "$f")" ] && echo >> "$f"; printf '%s\n' 'LINE' >> "$f"; } && { restorecon "$(readlink -f "$f")" >/dev/null 2>&1; echo added; }; fi`

// InstallLine returns the shell text that installs line, after checking that line is one safe public key.
func InstallLine(line string) (string, error) {
	pub, comment, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		return "", errors.New("that is not a public key line")
	}
	clean := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))) + " " + Comment(comment)
	return strings.ReplaceAll(remoteInstall, "LINE", clean), nil
}

// ConsoleCommand is the one-liner for a person to paste into the BIG-IP's console or an admin session.
func ConsoleCommand(line string) (string, error) {
	pub, comment, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		return "", errors.New("that is not a public key line")
	}
	clean := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))) + " " + Comment(comment)
	return "mkdir -p /root/.ssh && chmod 700 /root/.ssh && grep -qxF -- '" + clean + "' /root/.ssh/authorized_keys 2>/dev/null || echo '" + clean + "' >> /root/.ssh/authorized_keys; chmod 600 /root/.ssh/authorized_keys; restorecon \"$(readlink -f /root/.ssh/authorized_keys)\"", nil
}

// Auth is how the one-time login proves who it is: a password, or an admin key already trusted there.
type Auth struct {
	Password string
	KeyPath  string
}

func (a Auth) methods() ([]ssh.AuthMethod, error) {
	var m []ssh.AuthMethod
	if a.KeyPath != "" {
		b, err := os.ReadFile(a.KeyPath)
		if err != nil {
			return nil, err
		}
		s, err := ssh.ParsePrivateKey(b)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", a.KeyPath, err)
		}
		m = append(m, ssh.PublicKeys(s))
	}
	if a.Password != "" {
		pw := a.Password
		m = append(m, ssh.Password(pw), ssh.KeyboardInteractive(func(string, string, []string, []bool) ([]string, error) { return []string{pw}, nil }))
	}
	if len(m) == 0 {
		return nil, errors.New("no password and no key to log in with")
	}
	return m, nil
}

// ErrNoPasswordLogin says the BIG-IP did not accept this way of logging in.
var ErrNoPasswordLogin = errors.New("the BIG-IP did not accept the login: it may not allow root password login (or the password is wrong)")

func dial(ctx context.Context, user, host string, port int, auth []ssh.AuthMethod, hk ssh.HostKeyCallback, algos []string, timeout time.Duration) (*ssh.Client, error) {
	d := net.Dialer{Timeout: timeout}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	conn.SetDeadline(time.Now().Add(timeout))
	c, ch, rq, err := ssh.NewClientConn(conn, addr, &ssh.ClientConfig{User: user, Auth: auth, HostKeyCallback: hk, HostKeyAlgorithms: algos, Timeout: timeout})
	if err != nil {
		conn.Close()
		return nil, err
	}
	conn.SetDeadline(time.Time{})
	return ssh.NewClient(c, ch, rq), nil
}

func run(c *ssh.Client, cmd string) (string, string, error) {
	s, err := c.NewSession()
	if err != nil {
		return "", "", err
	}
	defer s.Close()
	var out, errb limitedBuf
	s.Stdout, s.Stderr = &out, &errb
	err = s.Run(cmd)
	return out.String(), errb.String(), err
}

type limitedBuf struct{ b []byte }

func (l *limitedBuf) Write(p []byte) (int, error) {
	if len(l.b) < 64<<10 {
		l.b = append(l.b, p...)
	}
	return len(p), nil
}
func (l *limitedBuf) String() string { return string(l.b) }

// Target is a BIG-IP to log in to.
type Target struct {
	Host       string
	Port       int
	User       string
	KnownHosts string
	// HostKey, when set, is the only key accepted: known_hosts is then not read. A person has just confirmed it, and
	// the file could have changed since.
	HostKey ssh.PublicKey
}

// hostKeys is how a login checks who it talks to, and the key types to ask for (nil: the usual ones).
func (t *Target) hostKeys() (ssh.HostKeyCallback, []string, error) {
	if t.HostKey == nil {
		cb, err := knownhosts.New(t.KnownHosts)
		return cb, pinnedFirst(t.KnownHosts, t.Host, t.Port), err
	}
	return ssh.FixedHostKey(t.HostKey), keyAlgos(t.HostKey.Type()), nil
}

func (t *Target) fill() {
	if t.Port == 0 {
		t.Port = 22
	}
	if t.User == "" {
		t.User = "root"
	}
}

// Authorize logs in once (password or admin key), adds the public key if it is not there, and returns
// "added" or "already". The host key must already be pinned in t.KnownHosts: pinning is a separate,
// confirmed step, never a side effect of a login. The password is not kept past this call.
func Authorize(ctx context.Context, t Target, a Auth, line string) (string, error) {
	t.fill()
	script, err := InstallLine(line)
	if err != nil {
		return "", err
	}
	methods, err := a.methods()
	if err != nil {
		return "", err
	}
	hk, algos, err := t.hostKeys()
	if err != nil {
		return "", fmt.Errorf("the host key of %s is not pinned yet: %w", t.Host, err)
	}
	c, err := dial(ctx, t.User, t.Host, t.Port, methods, hk, algos, 20*time.Second)
	if err != nil {
		var ke *knownhosts.KeyError
		switch {
		case errors.As(err, &ke) && len(ke.Want) == 0:
			return "", errors.New("the host key of " + t.Host + " is not pinned yet: pin it first (and check its fingerprint)")
		case errors.As(err, &ke):
			return "", errors.New("the BIG-IP's host key CHANGED from the pinned one: not logging in")
		case strings.Contains(err.Error(), "unable to authenticate"):
			return "", ErrNoPasswordLogin
		}
		return "", err
	}
	defer c.Close()
	out, errs, err := run(c, script)
	if err != nil {
		return "", fmt.Errorf("the BIG-IP refused the change: %s %v", strings.TrimSpace(errs), err)
	}
	switch s := strings.TrimSpace(out); s {
	case "added", "already":
		return s, nil
	default:
		return "", fmt.Errorf("unexpected answer from the BIG-IP (is its root shell bash?): %q", trunc(s, 200))
	}
}

func trunc(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// ---- testing the login ----

// Report is what a login test found.
type Report struct {
	HostKey    string // pinned | unknown | changed
	Login      bool
	Error      string
	Version    string
	ClientAddr string // the address the BIG-IP sees this server as
	SSHAllow   string
	Device     string   // the unit's own device name
	Peers      []Peer   // the other units of its sync-failover groups (an HA pair has one)
	Notes      []string // each a thing to fix, with the hint
}

// Peer is another unit of the same sync-failover device group.
type Peer struct {
	Name string `json:"name"`
	Addr string `json:"addr,omitempty"` // its management address
}

// haProbe prints each device ("dev=NAME|MANAGEMENT-IP|SELF") and the members of each sync-failover group
// ("dg=NAME,NAME"). The first management-ip counts: the word comes again in unicast-address. It only lists.
const haProbe = `; tmsh -q list cm device one-line 2>/dev/null | awk '{ip = ""; s = 0; for (i = 4; i < NF; i++) { if ($i == "management-ip" && ip == "") ip = $(i+1); if ($i == "self-device" && $(i+1) == "true") s = 1 } print "dev=" $3 "|" ip "|" s}'` +
	`; for g in $(tmsh -q list cm device-group one-line 2>/dev/null | awk '$1 == "cm" && $2 == "device-group" {print $3}'); do tmsh -q list cm device-group "$g" devices type 2>/dev/null | awk '$1 == "type" {t = $2} /^    devices \{/ {d = 1; next} d && /^    \}/ {d = 0; next} d && /^        [^ }]/ {m = m (m == "" ? "" : ",") $1} END {if (t == "sync-failover") print "dg=" m}'; done`

var deviceRx = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$`)

// readHA fills Device and Peers from the haProbe lines.
func (r *Report) readHA(lines []string) {
	name := func(s string) string { return strings.TrimPrefix(s, "/Common/") }
	addr := map[string]string{}
	for _, l := range lines {
		if v, ok := strings.CutPrefix(l, "dev="); ok {
			f := strings.Split(v, "|")
			if len(f) != 3 || !deviceRx.MatchString(name(f[0])) {
				continue
			}
			if a, err := netip.ParseAddr(f[1]); err == nil {
				addr[name(f[0])] = a.String()
			}
			if f[2] == "1" {
				r.Device = name(f[0])
			}
		}
	}
	seen := map[string]bool{r.Device: true}
	for _, l := range lines {
		v, ok := strings.CutPrefix(l, "dg=")
		if !ok || r.Device == "" {
			continue
		}
		mem := strings.Split(v, ",")
		if !slices.ContainsFunc(mem, func(m string) bool { return name(m) == r.Device }) {
			continue
		}
		for _, m := range mem {
			if m = name(m); !seen[m] && deviceRx.MatchString(m) {
				seen[m] = true
				r.Peers = append(r.Peers, Peer{Name: m, Addr: addr[m]})
			}
		}
	}
}

// TestLogin logs in with the key the way the tool does (this key only, host key checked) and looks at the
// BIG-IP's prerequisites. It changes nothing.
func TestLogin(ctx context.Context, t Target, keyPath string) *Report {
	t.fill()
	r := &Report{}
	b, err := os.ReadFile(keyPath)
	if err != nil {
		r.Error = "the key file cannot be read by this service (does it exist, and is it readable by the service account?)"
		return r
	}
	signer, err := ssh.ParsePrivateKey(b)
	if err != nil {
		r.Error = "the key file is not a usable private key (is it passphrase-protected?)"
		return r
	}
	hk, algos, kerr := t.hostKeys()
	if kerr != nil {
		r.HostKey = "unknown"
		r.Error = "the host key is not pinned yet"
		return r
	}
	c, err := dial(ctx, t.User, t.Host, t.Port, []ssh.AuthMethod{ssh.PublicKeys(signer)}, hk, algos, 20*time.Second)
	if err != nil {
		var ke *knownhosts.KeyError
		switch {
		case errors.As(err, &ke) && len(ke.Want) == 0:
			r.HostKey, r.Error = "unknown", "the host key is not pinned yet"
		case errors.As(err, &ke):
			r.HostKey, r.Error = "changed", "the BIG-IP's host key is different from the pinned one"
		case strings.Contains(err.Error(), "unable to authenticate"):
			r.HostKey, r.Error = "pinned", "the BIG-IP does not accept this key yet"
			r.Notes = append(r.Notes, "Put the public key on the BIG-IP (step 2). If you already did: check that /root/.ssh is mode 700 and authorized_keys mode 600, and that root login by key is allowed.")
			if signer.PublicKey().Type() == ssh.KeyAlgoED25519 {
				r.Notes = append(r.Notes, "This is an ed25519 key. Many BIG-IPs accept only ECDSA and RSA keys and ignore this type without saying so: make an ECDSA key and use that one.")
			}
		default:
			r.Error = err.Error()
			r.Notes = append(r.Notes, "Check that the address is right, the BIG-IP's management port is reachable from this server, and its SSH allow list includes this server.")
		}
		return r
	}
	defer c.Close()
	r.HostKey, r.Login = "pinned", true
	out, _, _ := run(c, `echo "ok"; echo "client=${SSH_CLIENT%% *}"; echo "version=$(tmsh -q show sys version 2>/dev/null | awk '/^ *Version/ {print $2; exit}')"; echo "allow=$(tmsh -q list sys sshd allow 2>/dev/null | tr -s ' \n' ' ')"`+haProbe)
	if !strings.HasPrefix(out, "ok\n") {
		r.Notes = append(r.Notes, "Logged in, but root's shell did not behave like bash. Appliance Mode, or a tmsh login shell, stops the tool: set root's shell to bash (tmsh modify auth user root shell bash).")
		return r
	}
	lines := strings.Split(out, "\n")
	r.readHA(lines)
	for _, l := range lines {
		switch {
		case strings.HasPrefix(l, "client="):
			r.ClientAddr = strings.TrimPrefix(l, "client=")
		case strings.HasPrefix(l, "version="):
			r.Version = strings.TrimPrefix(l, "version=")
		case strings.HasPrefix(l, "allow="):
			r.SSHAllow = strings.TrimSpace(strings.TrimPrefix(l, "allow="))
		}
	}
	if r.Version == "" {
		r.Notes = append(r.Notes, "tmsh did not answer: the tool needs a root bash shell on the BIG-IP with tmsh available.")
	}
	if r.SSHAllow != "" && !strings.Contains(r.SSHAllow, "ALL") && r.ClientAddr != "" && !strings.Contains(r.SSHAllow, r.ClientAddr) {
		r.Notes = append(r.Notes, "This server ("+r.ClientAddr+") is not named in the BIG-IP's SSH allow list ("+r.SSHAllow+"). It got in, but check the entry covers it for good (a network entry may): tmsh modify sys sshd allow add { "+r.ClientAddr+" }")
	}
	return r
}

// Fingerprint is the SHA256 fingerprint of a public key, as ssh-keygen -l prints it.
func Fingerprint(k ssh.PublicKey) string { return ssh.FingerprintSHA256(k) }
