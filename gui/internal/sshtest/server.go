// Package sshtest is a small SSH server for tests: it accepts a password and/or the keys in
// $Home/.ssh/authorized_keys, and runs exec requests with the real bash, with HOME set to a throwaway folder
// and a stub tmsh in PATH. It lets the key wizard be tested against something that really speaks SSH.
package sshtest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"
)

type Server struct {
	Host     string
	Port     int
	Home     string
	HostKey  ssh.PublicKey
	ECDSAKey ssh.PublicKey // StartTwoKeys only
	Allow    string        // what the stub "tmsh list sys sshd allow" prints
	ln       net.Listener
	cfg      *ssh.ServerConfig
	mu       sync.Mutex
	Logins   []string // "password", "key"
	Shell    string   // "bash" (default) or "tmsh": a root shell that is not bash, as in Appliance Mode
}

// StartTwoKeys is Start with a second host key (ECDSAKey), as a BIG-IP has several.
func StartTwoKeys(t testing.TB, password string) *Server { t.Helper(); return start(t, password, true) }

// Start runs the server on 127.0.0.1. password "" turns password login off.
func Start(t testing.TB, password string) *Server { t.Helper(); return start(t, password, false) }

func start(t testing.TB, password string, two bool) *Server {
	t.Helper()
	_, hk, _ := ed25519.GenerateKey(rand.Reader)
	signer, err := ssh.NewSignerFromKey(hk)
	if err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	bin := filepath.Join(home, "bin")
	os.MkdirAll(bin, 0o755)
	s := &Server{Host: "127.0.0.1", Home: home, HostKey: signer.PublicKey(), Allow: "{ ALL }"}
	os.WriteFile(filepath.Join(bin, "tmsh"), []byte(`#!/bin/bash
case "$*" in
  *"show sys version"*) printf 'Sys::Version\nMain Package\n  Product     BIG-IP\n  Version     17.1.3.4\n' ;;
  *"list sys sshd allow"*) printf 'sys sshd {\n    allow %s\n}\n' "$ALLOW" ;;
  *"list cm"*) [ -f "$HOME/cm" ] && . "$HOME/cm" ;;
esac
`), 0o755)
	s.cfg = &ssh.ServerConfig{}
	s.cfg.AddHostKey(signer)
	if two {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		ec, err := ssh.NewSignerFromKey(k)
		if err != nil {
			t.Fatal(err)
		}
		s.cfg.AddHostKey(ec)
		s.ECDSAKey = ec.PublicKey()
	}
	if password != "" {
		s.cfg.PasswordCallback = func(c ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
			if c.User() == "root" && string(p) == password {
				s.mu.Lock()
				s.Logins = append(s.Logins, "password")
				s.mu.Unlock()
				return nil, nil
			}
			return nil, os.ErrPermission
		}
	}
	s.cfg.PublicKeyCallback = func(c ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		b, err := os.ReadFile(filepath.Join(s.Home, ".ssh", "authorized_keys"))
		if err != nil || c.User() != "root" {
			return nil, os.ErrPermission
		}
		for len(b) > 0 {
			pk, _, _, rest, err := ssh.ParseAuthorizedKey(b)
			if err != nil {
				break
			}
			if bytes.Equal(pk.Marshal(), k.Marshal()) {
				s.mu.Lock()
				s.Logins = append(s.Logins, "key")
				s.mu.Unlock()
				return nil, nil
			}
			b = rest
		}
		return nil, os.ErrPermission
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s.ln = ln
	s.Port = ln.Addr().(*net.TCPAddr).Port
	go s.serve()
	t.Cleanup(func() { ln.Close() })
	return s
}

func (s *Server) Addr() string { return net.JoinHostPort(s.Host, strconv.Itoa(s.Port)) }

func (s *Server) serve() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handle(c)
	}
}

func (s *Server) handle(nc net.Conn) {
	defer nc.Close()
	conn, chans, reqs, err := ssh.NewServerConn(nc, s.cfg)
	if err != nil {
		return
	}
	defer conn.Close()
	go ssh.DiscardRequests(reqs)
	for nch := range chans {
		if nch.ChannelType() != "session" {
			nch.Reject(ssh.UnknownChannelType, "no")
			continue
		}
		ch, creqs, err := nch.Accept()
		if err != nil {
			continue
		}
		go func() {
			defer ch.Close()
			for r := range creqs {
				if r.Type != "exec" {
					r.Reply(false, nil)
					continue
				}
				var p struct{ Cmd string }
				ssh.Unmarshal(r.Payload, &p)
				r.Reply(true, nil)
				var cmd *exec.Cmd
				if s.Shell == "tmsh" {
					ch.Write([]byte("syntax error: [" + p.Cmd[:min(10, len(p.Cmd))] + "]\n"))
					ch.SendRequest("exit-status", false, ssh.Marshal(struct{ C uint32 }{1}))
					return
				}
				cmd = exec.Command("bash", "-c", p.Cmd)
				cmd.Env = []string{"HOME=" + s.Home, "PATH=" + filepath.Join(s.Home, "bin") + ":/usr/bin:/bin", "ALLOW=" + s.Allow,
					"SSH_CLIENT=127.0.0.1 40000 22"}
				cmd.Stdout, cmd.Stderr = ch, ch.Stderr()
				code := 0
				if err := cmd.Run(); err != nil {
					code = 1
					if ee, ok := err.(*exec.ExitError); ok {
						code = ee.ExitCode()
					}
				}
				ch.SendRequest("exit-status", false, ssh.Marshal(struct{ C uint32 }{uint32(code)}))
				return
			}
		}()
	}
}
