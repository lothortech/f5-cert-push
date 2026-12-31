// f5-cert-push-gui is the web front end for f5-cert-push.sh. It is one program: it serves the pages
// ("serve") and manages the accounts from the console ("init", "passwd", "user ...").
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"

	"github.com/lothortech/f5-cert-push/gui/internal/runner"
	"github.com/lothortech/f5-cert-push/gui/internal/settings"
	"github.com/lothortech/f5-cert-push/gui/internal/users"
	"github.com/lothortech/f5-cert-push/gui/internal/web"
)

// version is set at build time (gui/build.sh: -ldflags "-X main.version=...").
var version = "2.8.0"

var usage = `f5-cert-push-gui ` + version + `

  serve                     run the web interface
  init                      create the manager account (the first one; console only)
  authorize-key --f5 NAME | --host ADDR [--peer ADDR]
                            put the tool's public key on a BIG-IP (password typed here, never in a browser)
  passwd NAME               set a user's password
  user add NAME [--role admin|user|viewer]
  user remove NAME
  user unlock NAME
  user role NAME admin|user|viewer
  user list
  remote status | enable --listen IP [--port N] --allow NET[,NET...] [--tls self-signed|custom --cert F --key F] | disable
  version

Options (every command):
  --data DIR     data folder (default $F5GUI_DATA or /var/lib/f5-cert-push-gui)

Options (serve):
  --listen ADDR  address and port for this run (default from Settings: 127.0.0.1:9446)
  --script FILE  f5-cert-push.sh (default: next to this program, else /opt/f5-cert-push/f5-cert-push.sh)
  --sort-script FILE  f5-cert-sort.sh for certificate uploads (default: next to the tool)
  --lab-dir DIR  the folder with build-lab.sh and remove-lab.sh, for the Lab pages (default: lab/ next to the tool)
  --config FILE  the tool's configuration (default /etc/f5-cert-push/f5-cert-push.conf, else /etc/f5-cert-push.conf)

The tool paths can also be kept in DATA/gui.json: {"script": "...", "config": "..."}.
How the interface is reached (address, allowed sources, HTTPS, sessions) is kept in DATA/settings.json; change it
on the Settings page or with "remote".
`

type guiFile struct {
	Script string `json:"script"`
	Config string `json:"config"`
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "serve":
		err = cmdServe(args)
	case "init":
		err = cmdInit(args)
	case "authorize-key":
		err = cmdAuthorize(args)
	case "passwd":
		err = cmdPasswd(args)
	case "remote":
		err = cmdRemote(args)
	case "user":
		err = cmdUser(args)
	case "version", "--version":
		fmt.Println("f5-cert-push-gui", version)
	case "help", "--help", "-h":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", cmd, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "f5-cert-push-gui:", err)
		os.Exit(1)
	}
}

func dataFlag(fs *flag.FlagSet) *string {
	def := os.Getenv("F5GUI_DATA")
	if def == "" {
		def = "/var/lib/f5-cert-push-gui"
	}
	return fs.String("data", def, "data folder")
}

func openStore(data string) (*users.Store, error) {
	if err := os.MkdirAll(data, 0o700); err != nil {
		return nil, err
	}
	return users.Open(filepath.Join(data, "users.json"))
}

// reorder puts the flags before the positional arguments, so "user add bob --role viewer" works.
func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") && a != "-" {
			flags = append(flags, a)
			if !strings.Contains(a, "=") && i+1 < len(args) && fs.Lookup(strings.TrimLeft(a, "-")) != nil {
				if f := fs.Lookup(strings.TrimLeft(a, "-")); f != nil {
					if _, isBool := f.Value.(interface{ IsBoolFlag() bool }); !isBool {
						i++
						flags = append(flags, args[i])
					}
				}
			}
		} else {
			pos = append(pos, a)
		}
	}
	return pos, fs.Parse(flags)
}

var stdin = bufio.NewReader(os.Stdin)

func readLine(prompt string) (string, error) {
	fmt.Fprint(os.Stderr, prompt)
	s, err := stdin.ReadString('\n')
	if err != nil && s == "" {
		return "", errors.New("no input")
	}
	return strings.TrimRight(s, "\r\n"), nil
}

// readPassword asks twice on a terminal; piped input (for scripts and tests) is one line per answer.
func readPassword(who string) (string, error) {
	if term.IsTerminal(int(os.Stdin.Fd())) {
		fmt.Fprintf(os.Stderr, "New password for %s (at least %d characters): ", who, users.MinPasswordLength)
		a, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return "", err
		}
		fmt.Fprint(os.Stderr, "Again: ")
		b, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return "", err
		}
		if string(a) != string(b) {
			return "", errors.New("the two passwords differ")
		}
		return string(a), nil
	}
	return readLine("")
}

func cmdInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	data := dataFlag(fs)
	if _, err := parse(fs, args); err != nil {
		return err
	}
	st, err := openStore(*data)
	if err != nil {
		return err
	}
	// run as root (sudo), these commands write users.json; it must end up readable by the service account
	defer handOver(filepath.Join(dataDir(*data), "users.json"), dataDir(*data))
	if st.Count() > 0 {
		return errors.New("accounts already exist; use 'user add' and 'passwd'")
	}
	name, err := readLine("Manager user name: ")
	if err != nil {
		return err
	}
	if err := users.ValidName(name); err != nil {
		return err
	}
	pw, err := readPassword(name)
	if err != nil {
		return err
	}
	if err := st.Add(name, users.Manager, pw); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Manager account %q created. Start the service and sign in.\n", name)
	return nil
}

func cmdPasswd(args []string) error {
	fs := flag.NewFlagSet("passwd", flag.ContinueOnError)
	data := dataFlag(fs)
	pos, err := parse(fs, args)
	if err != nil || len(pos) != 1 {
		return errors.New("usage: passwd NAME")
	}
	st, err := openStore(*data)
	if err != nil {
		return err
	}
	// run as root (sudo), these commands write users.json; it must end up readable by the service account
	defer handOver(filepath.Join(dataDir(*data), "users.json"), dataDir(*data))
	if _, ok := st.Get(pos[0]); !ok {
		return users.ErrNoUser
	}
	pw, err := readPassword(pos[0])
	if err != nil {
		return err
	}
	if err := st.SetPassword(pos[0], pw); err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "Password changed. Running sessions of that user end at their next request.")
	return nil
}

func cmdUser(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: user add|remove|unlock|role|list ...")
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("user "+sub, flag.ContinueOnError)
	data := dataFlag(fs)
	role := fs.String("role", "user", "role for 'user add'")
	pos, err := parse(fs, rest)
	if err != nil {
		return err
	}
	st, err := openStore(*data)
	if err != nil {
		return err
	}
	// run as root (sudo), these commands write users.json; it must end up readable by the service account
	defer handOver(filepath.Join(dataDir(*data), "users.json"), dataDir(*data))
	need := func(n int) error {
		if len(pos) != n {
			return fmt.Errorf("usage: user %s ...", sub)
		}
		return nil
	}
	switch sub {
	case "list":
		for _, a := range st.List() {
			state := ""
			if a.LockedUntil.After(time.Now()) {
				state = "  LOCKED until " + a.LockedUntil.Local().Format("15:04:05")
			}
			last := "never"
			if !a.LastLogin.IsZero() {
				last = a.LastLogin.Local().Format("2006-01-02 15:04") + " from " + a.LastAddr
			}
			fmt.Printf("%-24s %-8s last sign-in: %s%s\n", a.Name, a.Role, last, state)
		}
		return nil
	case "add":
		if err := need(1); err != nil {
			return err
		}
		if users.Role(*role) == users.Manager {
			return errors.New("the manager is created by 'init'")
		}
		pw, err := readPassword(pos[0])
		if err != nil {
			return err
		}
		return st.Add(pos[0], users.Role(*role), pw)
	case "remove":
		if err := need(1); err != nil {
			return err
		}
		return st.Remove(pos[0])
	case "unlock":
		if err := need(1); err != nil {
			return err
		}
		return st.Unlock(pos[0])
	case "role":
		if err := need(2); err != nil {
			return err
		}
		return st.SetRole(pos[0], users.Role(pos[1]))
	}
	return fmt.Errorf("unknown user command %q", sub)
}

func cmdServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	data := dataFlag(fs)
	listen := fs.String("listen", "", "address:port")
	script := fs.String("script", "", "f5-cert-push.sh")
	sortScript := fs.String("sort-script", "", "f5-cert-sort.sh (default: next to the tool; uploads are off without it)")
	labDir := fs.String("lab-dir", "", "the lab scripts' folder (default: lab/ next to the tool)")
	config := fs.String("config", "", "tool configuration")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	var cfg guiFile
	if b, err := os.ReadFile(filepath.Join(*data, "gui.json")); err == nil {
		if err := json.Unmarshal(b, &cfg); err != nil {
			return fmt.Errorf("%s/gui.json: %w", *data, err)
		}
	}
	pick := func(flagV, fileV, def string) string {
		switch {
		case flagV != "":
			return flagV
		case fileV != "":
			return fileV
		}
		return def
	}
	st, err := settings.Load(filepath.Join(*data, "settings.json"))
	if err != nil {
		return err
	}
	if *listen != "" {
		st.Listen = *listen
	}
	if err := st.Validate(); err != nil {
		return fmt.Errorf("the settings do not allow starting: %w", err)
	}
	addr := st.Listen
	defScript := "/opt/f5-cert-push/f5-cert-push.sh"
	if exe, err := os.Executable(); err == nil {
		if p := filepath.Join(filepath.Dir(exe), "f5-cert-push.sh"); fileExists(p) {
			defScript = p
		}
	}
	sc := pick(*script, cfg.Script, defScript)
	cf := pick(*config, cfg.Config, defaultConfig())
	if !fileExists(sc) {
		return fmt.Errorf("the tool %s does not exist (--script)", sc)
	}

	store, err := openStore(*data)
	if err != nil {
		return err
	}
	ss := *sortScript
	if ss == "" {
		if p := filepath.Join(filepath.Dir(sc), "f5-cert-sort.sh"); fileExists(p) {
			ss = p
		}
	} else if !fileExists(ss) {
		return fmt.Errorf("the sort helper %s does not exist (--sort-script)", ss)
	}
	ld := *labDir
	if ld == "" {
		ld = filepath.Join(filepath.Dir(sc), "lab")
	} else if !fileExists(filepath.Join(ld, "build-lab.sh")) {
		return fmt.Errorf("%s/build-lab.sh does not exist (--lab-dir)", ld)
	}
	lh, _, _ := net.SplitHostPort(addr)
	names := []string{"localhost", lh}
	if hn, err := os.Hostname(); err == nil && hn != "" {
		names = append(names, hn)
	}
	names = append(names, st.PublicHosts...)
	tc, fp, err := tlsConfig(st, *data, names)
	if err != nil {
		return fmt.Errorf("HTTPS: %w", err)
	}
	srv, err := web.New(store, &runner.Runner{Script: sc, Config: cf, SortScript: ss, LabDir: ld}, *data, names, tc != nil)
	if err != nil {
		return err
	}
	defer srv.Close()
	if err := srv.ApplySettings(st, tc != nil); err != nil {
		return err
	}
	hs := &http.Server{Addr: addr, Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout: 30 * time.Second, WriteTimeout: 2 * time.Minute, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 32 << 10}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	srv.SetBound(ln.Addr())
	ln = web.PermitListener{Listener: ln, S: srv}
	scheme := "http"
	if tc != nil {
		ln = tls.NewListener(ln, tc)
		hs.TLSConfig = tc
		scheme = "https"
	}
	fmt.Fprintf(os.Stderr, "f5-cert-push-gui %s listening on %s://%s (tool %s, configuration %s)\n", version, scheme, addr, sc, cf)
	if fp != "" {
		fmt.Fprintf(os.Stderr, "certificate SHA-256 fingerprint: %s\n", fp)
	}
	if st.Remote() {
		fmt.Fprintf(os.Stderr, "reachable from: %s\n", strings.Join(st.Allow, ", "))
	}
	if store.Count() == 0 {
		fmt.Fprintln(os.Stderr, "no accounts yet: run 'f5-cert-push-gui init' on this machine")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	bgctx, bgstop := context.WithCancel(ctx)
	defer bgstop() // runs before srv.Close, which waits for the background work
	srv.StartBackground(bgctx)
	go func() {
		<-ctx.Done()
		sh, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		hs.Shutdown(sh)
	}()
	if err := hs.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// defaultConfig is where the installer puts the configuration, or the older place when only that one exists.
func defaultConfig() string {
	const own, old = "/etc/f5-cert-push/f5-cert-push.conf", "/etc/f5-cert-push.conf"
	if !fileExists(own) && fileExists(old) {
		return old
	}
	return own
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

// cmdRemote shows, turns on or turns off access from other machines. It edits DATA/settings.json, which is
// what the Settings page edits; the service picks the address, port and HTTPS up at its next restart.
func cmdRemote(args []string) error {
	if len(args) == 0 {
		return errors.New("remote: status, enable or disable")
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("remote "+sub, flag.ContinueOnError)
	data := dataFlag(fs)
	listen := fs.String("listen", "", "IP address of this machine to listen on")
	port := fs.Int("port", 0, "port (default: as it is now, 9446 at first)")
	allow := fs.String("allow", "", "allowed sources: addresses or networks, comma separated")
	mode := fs.String("tls", "", "self-signed or custom (default: as it is now, self-signed at first)")
	cert := fs.String("cert", "", "certificate file (with --tls custom)")
	key := fs.String("key", "", "key file (with --tls custom)")
	if _, err := parse(fs, rest); err != nil {
		return err
	}
	path := filepath.Join(*data, "settings.json")
	st, err := settings.Load(path)
	if err != nil {
		return err
	}
	switch sub {
	case "status":
		fmt.Printf("listen   %s\nremote   %v\nallow    %s\nhttps    %s\nsession  %d min idle, %d h at most\n", st.Listen, st.Remote(), strings.Join(st.Allow, ", "), st.TLS, st.IdleMinutes, st.MaxHours)
		return nil
	case "enable":
		if *listen == "" || *allow == "" {
			return errors.New("remote enable needs --listen IP and --allow NET (an address or network); there is no 'anywhere'")
		}
		pt := fmt.Sprint(settings.DefaultPort)
		if _, now, err := net.SplitHostPort(st.Listen); err == nil {
			pt = now
		}
		if *port != 0 {
			pt = fmt.Sprint(*port)
		}
		st.Listen = net.JoinHostPort(*listen, pt)
		st.Allow = nil
		for _, a := range strings.Split(*allow, ",") {
			if a = strings.TrimSpace(a); a != "" {
				st.Allow = append(st.Allow, a)
			}
		}
		// without --tls, HTTPS stays as it is: an administrator's own certificate must not be dropped by a new address
		if *mode != "" || *cert != "" || *key != "" || st.TLS == settings.TLSOff {
			if *mode == "" {
				*mode = settings.TLSSelfSigned
				if *cert != "" || *key != "" {
					*mode = settings.TLSCustom
				}
			}
			st.TLS, st.CertFile, st.KeyFile = *mode, *cert, *key
		}
	case "disable":
		d := settings.Default()
		st.Listen, st.TLS, st.CertFile, st.KeyFile = d.Listen, d.TLS, "", ""
	default:
		return fmt.Errorf("unknown remote command %q", sub)
	}
	if err := settings.Save(path, st); err != nil {
		return err
	}
	handOver(path, dataDir(*data))
	fmt.Printf("saved %s; restart the service to apply (systemctl restart f5-cert-push-gui)\n", path)
	return nil
}
