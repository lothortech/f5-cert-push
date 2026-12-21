// Command simssh is a real SSH server in front of the emulated BIG-IP (tests/sim), for tests/e2e-install.sh: the
// interface, the ssh client and the tool all speak real SSH to it, and what they run on "the BIG-IP" runs in the
// emulator. It is a test program: it takes one password and the keys in HOME/.ssh/authorized_keys, for root.
//
//	simssh -listen 127.0.0.1:2211 -home DIR -password PW -- COMMAND ARGS...
//
// Each request runs COMMAND ARGS... "the remote command".
package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"

	"golang.org/x/crypto/ssh"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:0", "address")
	home := flag.String("home", "", "root's home folder on the unit")
	password := flag.String("password", "", "root's password")
	flag.Parse()
	hk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(hk)
	if err != nil {
		log.Fatal(err)
	}
	refused := errors.New("refused")
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
			if c.User() == "root" && *password != "" && string(p) == *password {
				return nil, nil
			}
			return nil, refused
		},
		PublicKeyCallback: func(c ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			// like many BIG-IPs: an ed25519 key is ignored
			b, err := os.ReadFile(filepath.Join(*home, ".ssh", "authorized_keys"))
			for err == nil && len(b) > 0 && c.User() == "root" && k.Type() != ssh.KeyAlgoED25519 {
				var pk ssh.PublicKey
				if pk, _, _, b, err = ssh.ParseAuthorizedKey(b); err == nil && bytes.Equal(pk.Marshal(), k.Marshal()) {
					return nil, nil
				}
			}
			return nil, refused
		},
	}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(ssh.FingerprintSHA256(signer.PublicKey()))
	for {
		c, err := ln.Accept()
		if err != nil {
			log.Fatal(err)
		}
		go serve(c, cfg, *home, flag.Args())
	}
}

func serve(nc net.Conn, cfg *ssh.ServerConfig, home string, argv []string) {
	defer nc.Close()
	conn, chans, reqs, err := ssh.NewServerConn(nc, cfg)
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
		go session(ch, creqs, home, argv)
	}
}

func session(ch ssh.Channel, reqs <-chan *ssh.Request, home string, argv []string) {
	started := false
	for r := range reqs {
		if r.Type != "exec" || started {
			r.Reply(false, nil)
			continue
		}
		started = true
		var p struct{ Cmd string }
		ssh.Unmarshal(r.Payload, &p)
		r.Reply(true, nil)
		go func() {
			defer ch.Close()
			cmd := exec.Command(argv[0], append(append([]string{}, argv[1:]...), p.Cmd)...)
			cmd.Env = append(os.Environ(), "HOME="+home, "SSH_CLIENT=127.0.0.1 40000 22")
			cmd.Stdout, cmd.Stderr = ch, ch.Stderr()
			in, err := cmd.StdinPipe()
			code := 255
			if err == nil && cmd.Start() == nil {
				go func() { io.Copy(in, ch); in.Close() }()
				cmd.Wait()
				code = cmd.ProcessState.ExitCode()
			}
			ch.SendRequest("exit-status", false, ssh.Marshal(struct{ C uint32 }{uint32(code)}))
		}()
	}
}
