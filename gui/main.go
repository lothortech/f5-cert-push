// f5-cert-push-gui is the web front end for f5-cert-push.sh. It is one program: it serves the pages
// ("serve") and manages the accounts from the console ("init", "passwd", "user ...").
package main

import (
	"bufio"
	"context"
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
	"github.com/lothortech/f5-cert-push/gui/internal/users"
	"github.com/lothortech/f5-cert-push/gui/internal/web"
)

const version = "0.1.0-dev"

const usage = `f5-cert-push-gui ` + version + `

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
  version

Options (every command):
  --data DIR     data folder (default $F5GUI_DATA or /var/lib/f5-cert-push-gui)

Options (serve):
  --listen ADDR  address and port (default 127.0.0.1:9446; only loopback addresses in this version)
  --script FILE  f5-cert-push.sh (default: next to this program, else /opt/f5-cert-push/f5-cert-push.sh)
  --sort-script FILE  f5-cert-sort.sh for certificate uploads (default: next to the tool)
  --config FILE  the tool's configuration (default /etc/f5-cert-push.conf)

The settings can also be kept in DATA/gui.json: {"listen": "...", "script": "...", "config": "..."}.
`

type settings struct {
	Listen string `json:"listen"`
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

func loopback(addr string) error {
	h, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("--listen %q: %w", addr, err)
	}
	if h == "localhost" {
		return nil
	}
	if ip := net.ParseIP(h); ip != nil && ip.IsLoopback() {
		return nil
	}
	return fmt.Errorf("--listen %q: only loopback addresses are allowed in this version (remote access needs the HTTPS and allow-list support that comes later)", addr)
}

func cmdServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	data := dataFlag(fs)
	listen := fs.String("listen", "", "address:port")
	script := fs.String("script", "", "f5-cert-push.sh")
	sortScript := fs.String("sort-script", "", "f5-cert-sort.sh (default: next to the tool; uploads are off without it)")
	config := fs.String("config", "", "tool configuration")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	var cfg settings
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
	addr := pick(*listen, cfg.Listen, "127.0.0.1:9446")
	if err := loopback(addr); err != nil {
		return err
	}
	defScript := "/opt/f5-cert-push/f5-cert-push.sh"
	if exe, err := os.Executable(); err == nil {
		if p := filepath.Join(filepath.Dir(exe), "f5-cert-push.sh"); fileExists(p) {
			defScript = p
		}
	}
	sc := pick(*script, cfg.Script, defScript)
	cf := pick(*config, cfg.Config, "/etc/f5-cert-push.conf")
	if !fileExists(sc) {
		return fmt.Errorf("the tool %s does not exist (--script)", sc)
	}

	st, err := openStore(*data)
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
	srv, err := web.New(st, &runner.Runner{Script: sc, Config: cf, SortScript: ss}, *data, nil, false)
	if err != nil {
		return err
	}
	defer srv.Close()
	hs := &http.Server{Addr: addr, Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout: 30 * time.Second, WriteTimeout: 2 * time.Minute, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 32 << 10}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "f5-cert-push-gui %s listening on http://%s (tool %s, configuration %s)\n", version, addr, sc, cf)
	if st.Count() == 0 {
		fmt.Fprintln(os.Stderr, "no accounts yet: run 'f5-cert-push-gui init' on this machine")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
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

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }
