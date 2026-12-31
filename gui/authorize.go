package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/term"

	"github.com/lothortech/f5-cert-push/gui/internal/conf"
	"github.com/lothortech/f5-cert-push/gui/internal/sshkey"
)

// cmdAuthorize puts the tool's public key on a BIG-IP, using a password (or an admin key) typed here at the
// console: it never goes through a browser. The BIG-IP's host key is pinned first, after you confirm its
// fingerprint against what the BIG-IP's own console shows.
func cmdAuthorize(args []string) error {
	fs := flag.NewFlagSet("authorize-key", flag.ContinueOnError)
	data := dataFlag(fs)
	f5name := fs.String("f5", "", "a BIG-IP name from the tool's configuration")
	host := fs.String("host", "", "BIG-IP management address")
	peer := fs.String("peer", "", "the other unit of an HA pair")
	port := fs.Int("port", 22, "SSH port")
	user := fs.String("user", "root", "SSH account")
	keyName := fs.String("key", "", "which key (default: the only one)")
	admin := fs.String("admin-key", "", "log in with this private key instead of a password")
	kh := fs.String("known-hosts", "", "known_hosts file to pin the host key in (default: from the configuration, else the service account's own: DATA/.ssh/known_hosts)")
	config := fs.String("config", "", "the tool's configuration (with --f5)")
	fp := fs.String("fingerprint", "", "the host key fingerprint read on the BIG-IP console (SHA256:...), for scripts; for a pair, both in one value")
	pwStdin := fs.Bool("password-stdin", false, "read the password from one line of standard input")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	type target struct {
		sshkey.Target
		label string
	}
	var targets []target
	switch {
	case *f5name != "" && *host != "":
		return errors.New("give --f5 or --host, not both")
	case *f5name != "":
		cf := *config
		if cf == "" {
			var cfg guiFile
			if b, err := os.ReadFile(filepath.Join(*data, "gui.json")); err == nil {
				json.Unmarshal(b, &cfg)
			}
			cf = cfg.Config
			if cf == "" {
				cf = defaultConfig()
			}
		}
		b, err := os.ReadFile(cf)
		if err != nil {
			return err
		}
		found := false
		for _, f := range conf.Parse(string(b)).F5s() {
			if f.Name == *f5name {
				found = true
				t := sshkey.Target{Host: f.Host, Port: f.Port, User: f.User, KnownHosts: f.KnownHosts}
				targets = append(targets, target{t, f.Name})
			}
		}
		if !found {
			return fmt.Errorf("no [f5:%s] in %s", *f5name, cf)
		}
	case *host != "":
		targets = append(targets, target{sshkey.Target{Host: *host, Port: *port, User: *user}, *host})
		if *peer != "" {
			targets = append(targets, target{sshkey.Target{Host: *peer, Port: *port, User: *user}, *peer})
		}
	default:
		return errors.New("give --f5 NAME or --host ADDRESS (and --peer ADDRESS for the other unit of a pair)")
	}
	for i := range targets {
		if *kh != "" {
			targets[i].KnownHosts = *kh // typed here, at the console: trusted
		} else if targets[i].KnownHosts != "" {
			if err := knownHostsAllowedAsRoot(targets[i].KnownHosts, dataDir(*data)); err != nil {
				return err
			}
		}
		if targets[i].KnownHosts == "" {
			p, err := defaultKnownHosts(dataDir(*data))
			if err != nil {
				return err
			}
			targets[i].KnownHosts = p
		}
	}

	keys := sshkey.List(filepath.Join(*data, "keys"))
	var key *sshkey.Key
	for _, k := range keys {
		if *keyName == "" || k.Name == *keyName {
			if key != nil {
				return errors.New("there is more than one key: choose with --key NAME")
			}
			key = k
		}
	}
	if key == nil {
		return errors.New("no key to put on the BIG-IP: make one first (the SSH keys page), or check --key and --data")
	}
	fmt.Fprintf(os.Stderr, "Key %s (%s)\n  %s\n\n", key.Name, key.Type, key.Fingerprint)

	auth := sshkey.Auth{KeyPath: *admin}
	if *admin == "" {
		pw, err := readSecret(*pwStdin, fmt.Sprintf("Password of %s on the BIG-IP (not stored, not shown): ", *user))
		if err != nil {
			return err
		}
		auth.Password = pw
		defer func() { auth.Password = "" }()
	}
	ctx := context.Background()
	failed := false
	for _, t := range targets {
		fmt.Fprintf(os.Stderr, "== %s (%s:%d)\n", t.label, t.Host, t.Port)
		var err error
		if t.HostKey, err = pinHostKey(ctx, t.Target, *fp, dataDir(*data), *kh != ""); err != nil {
			fmt.Fprintln(os.Stderr, "   not done:", err)
			failed = true
			continue
		}
		res, err := sshkey.Authorize(ctx, t.Target, auth, key.Line)
		if err != nil {
			fmt.Fprintln(os.Stderr, "   not done:", err)
			if errors.Is(err, sshkey.ErrNoPasswordLogin) {
				fmt.Fprintln(os.Stderr, "   Use the instructions instead: the SSH keys page shows the line and the command to run on the BIG-IP.")
			}
			failed = true
			continue
		}
		fmt.Fprintf(os.Stderr, "   key %s\n", map[string]string{"added": "added to authorized_keys", "already": "was already there"}[res])
		r := sshkey.TestLogin(ctx, t.Target, key.Path)
		if !r.Login {
			fmt.Fprintf(os.Stderr, "   login with the key FAILED: %s\n", r.Error)
			failed = true
		} else {
			fmt.Fprintf(os.Stderr, "   login with the key works (BIG-IP %s)\n", r.Version)
		}
		for _, n := range r.Notes {
			fmt.Fprintln(os.Stderr, "   note:", n)
		}
	}
	if failed {
		return errors.New("not every BIG-IP is ready")
	}
	fmt.Fprintln(os.Stderr, "\nDone. The SSH keys page will show it as working. Nothing was stored but the key on the BIG-IP and the host key in known_hosts.")
	return nil
}

// readSecret reads a password from the terminal (not echoed), or one line from stdin when asked.
func readSecret(fromStdin bool, prompt string) (string, error) {
	if fromStdin {
		s, err := stdin.ReadString('\n')
		if err != nil && s == "" {
			return "", errors.New("no password on standard input")
		}
		return strings.TrimRight(s, "\r\n"), nil
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return "", errors.New("this needs a terminal to type the password in (or --password-stdin, or --admin-key)")
	}
	fmt.Fprint(os.Stderr, prompt)
	b, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", err
	}
	s := string(b)
	for i := range b {
		b[i] = 0
	}
	if s == "" {
		return "", errors.New("an empty password")
	}
	return s, nil
}

// pinHostKey makes sure the BIG-IP's host key is in known_hosts, asking you to confirm its fingerprint
// against the BIG-IP's own console first. A key that is already pinned is just checked, with one exception: when root
// runs this, a file another account may have written is no proof of what the console showed, so it is asked again
// before anything is sent. It returns the key, and the login must accept only that one. typed: the file was named on this command line; any other is written with the service's rights only.
func pinHostKey(ctx context.Context, t sshkey.Target, given, data string, typed bool) (ssh.PublicKey, error) {
	key, err := sshkey.ScanHostKey(ctx, t.Host, t.Port, t.KnownHosts, 15*time.Second)
	if err != nil {
		return nil, fmt.Errorf("cannot reach %s:%d: %w", t.Host, t.Port, err)
	}
	fpr := sshkey.Fingerprint(key)
	st, err := sshkey.Known(t.KnownHosts, t.Host, t.Port, key)
	if err != nil {
		return nil, err
	}
	pinned := st == "pinned"
	switch {
	case pinned && given == "" && os.Geteuid() != 0:
		fmt.Fprintf(os.Stderr, "   host key already pinned (%s)\n", fpr)
		return key, nil
	case st == "changed":
		return nil, fmt.Errorf("the host key CHANGED: %s is not the pinned one. Do not continue; if the BIG-IP was reinstalled, remove its old line from %s first", fpr, t.KnownHosts)
	}
	fmt.Fprintf(os.Stderr, "   the BIG-IP presents this host key%s:\n     %s\n   On the BIG-IP console run:  for f in /config/ssh/ssh_host_*_key.pub /etc/ssh/ssh_host_*_key.pub; do [ -f $f ] && ssh-keygen -lf $f; done\n", map[bool]string{true: " (pinned before; confirm it once more)", false: ", not yet trusted"}[pinned], fpr)
	answer := given
	if answer == "" {
		if !term.IsTerminal(int(os.Stdin.Fd())) {
			return nil, errors.New("the fingerprint must be confirmed: pass --fingerprint SHA256:... or run this at a terminal")
		}
		answer, err = readLine("   Paste the matching line (or its fingerprint) from the console: ")
		if err != nil {
			return nil, err
		}
	}
	if !strings.Contains(answer, fpr) {
		return nil, errors.New("that is not the fingerprint the BIG-IP presents: NOT pinned, nothing sent. If you are sure the address is right, someone may be in the way")
	}
	if pinned {
		fmt.Fprintln(os.Stderr, "   host key confirmed; it was already pinned in", t.KnownHosts)
		return key, nil
	}
	pin := func() error { return sshkey.Pin(t.KnownHosts, t.Host, t.Port, key) }
	if !typed {
		// the default file, or one the configuration names (the service can edit that): only with the service
		// account's rights, never root's
		if err := withServiceFiles(data, func() error {
			if err := os.MkdirAll(filepath.Dir(t.KnownHosts), 0o700); err != nil {
				return err
			}
			return pin()
		}); err != nil {
			return nil, fmt.Errorf("%w (if the service account is not meant to write %s, name it here with --known-hosts)", err, t.KnownHosts)
		}
	} else {
		if err := pin(); err != nil {
			return nil, err
		}
		handOver(t.KnownHosts, data)
	}
	fmt.Fprintln(os.Stderr, "   host key pinned in", t.KnownHosts)
	return key, nil
}

func itoa(n int) string { return strconv.Itoa(n) }
