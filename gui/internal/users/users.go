// Package users keeps the GUI's accounts: names, roles and argon2id password hashes, in one file that
// only the service account can read. The command line (init, passwd, user ...) and the running server
// share the file, so every operation re-reads it first.
package users

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

type Role string

const (
	Manager Role = "manager" // the first account; can do everything, and cannot be removed
	Admin   Role = "admin"   // adds and removes accounts
	User    Role = "user"    // runs actions and edits the configuration
	Viewer  Role = "viewer"  // read-only
)

func (r Role) Valid() bool { return r == Manager || r == Admin || r == User || r == Viewer }

// CanRun reports whether the role may start actions that contact a BIG-IP.
func (r Role) CanRun() bool { return r == Manager || r == Admin || r == User }

// CanEditConfig reports whether the role may change the tool's configuration file.
func (r Role) CanEditConfig() bool { return r == Manager || r == Admin }

// CanManageUsers reports whether the role may add and remove accounts.
func (r Role) CanManageUsers() bool { return r == Manager || r == Admin }

const (
	// MaxFailures consecutive wrong passwords lock the account for LockFor.
	MaxFailures = 5
	LockFor     = 15 * time.Minute
)

var (
	ErrBadLogin = errors.New("invalid user name or password")
	ErrExists   = errors.New("that user already exists")
	ErrNoUser   = errors.New("no such user")
	ErrManager  = errors.New("the manager account cannot be removed or demoted")
	ErrNoInit   = errors.New("no accounts exist yet: run 'sudo f5-cert-push-gui init'")
)

type Account struct {
	Name        string    `json:"name"`
	Role        Role      `json:"role"`
	Hash        string    `json:"hash"`
	Created     time.Time `json:"created"`
	Failed      int       `json:"failed,omitempty"`
	LockedUntil time.Time `json:"locked_until,omitempty"`
	LastLogin   time.Time `json:"last_login,omitempty"`
	LastAddr    string    `json:"last_addr,omitempty"`
}

type file struct {
	Version int        `json:"version"`
	Users   []*Account `json:"users"`
}

type Store struct {
	path string
	mu   sync.Mutex
	m    map[string]*Account
	// a hash to verify against when the user does not exist, so the time taken does not reveal it
	dummy string
}

// Open reads the accounts file (a missing file is an empty store).
func Open(path string) (*Store, error) {
	s := &Store{path: path, m: map[string]*Account{}}
	s.dummy, _ = HashPassword("not-a-real-account-password")
	if err := s.load(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) load() error {
	b, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		s.m = map[string]*Account{}
		return nil
	}
	if err != nil {
		return err
	}
	var f file
	if err := json.Unmarshal(b, &f); err != nil {
		return fmt.Errorf("%s: %w", s.path, err)
	}
	m := map[string]*Account{}
	for _, a := range f.Users {
		m[a.Name] = a
	}
	s.m = m
	return nil
}

func (s *Store) save() error {
	f := file{Version: 1}
	for _, a := range s.m {
		f.Users = append(f.Users, a)
	}
	sort.Slice(f.Users, func(i, j int) bool { return f.Users[i].Name < f.Users[j].Name })
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".users-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil && !isWindows() {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), s.path)
}

func isWindows() bool { return filepath.Separator == '\\' }

// ValidName: 1 to 64 characters, any text except control characters and leading or trailing spaces.
func ValidName(n string) error {
	if !utf8.ValidString(n) || n == "" {
		return errors.New("the user name is empty or not valid text")
	}
	if utf8.RuneCountInString(n) > 64 {
		return errors.New("the user name is longer than 64 characters")
	}
	for _, r := range n {
		if unicode.IsControl(r) {
			return errors.New("the user name contains a control character")
		}
	}
	if n[0] == ' ' || n[len(n)-1] == ' ' {
		return errors.New("the user name starts or ends with a space")
	}
	return nil
}

// Count returns the number of accounts.
func (s *Store) Count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.load()
	return len(s.m)
}

// Add creates an account. The first one must be the manager, and there is only ever one manager.
func (s *Store) Add(name string, role Role, pw string) error {
	if err := ValidName(name); err != nil {
		return err
	}
	if !role.Valid() {
		return fmt.Errorf("unknown role %q (manager, admin, user or viewer)", role)
	}
	if err := CheckPassword(pw, name); err != nil {
		return err
	}
	h, err := HashPassword(pw)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.load(); err != nil {
		return err
	}
	if _, ok := s.m[name]; ok {
		return ErrExists
	}
	hasManager := false
	for _, a := range s.m {
		if a.Role == Manager {
			hasManager = true
		}
	}
	switch {
	case len(s.m) == 0 && role != Manager:
		return errors.New("the first account must be the manager")
	case role == Manager && hasManager:
		return errors.New("there is already a manager")
	}
	s.m[name] = &Account{Name: name, Role: role, Hash: h, Created: time.Now().UTC()}
	return s.save()
}

func (s *Store) Get(name string) (Account, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.load()
	a, ok := s.m[name]
	if !ok {
		return Account{}, false
	}
	return *a, true
}

func (s *Store) List() []Account {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.load()
	var out []Account
	for _, a := range s.m {
		out = append(out, *a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (s *Store) mutate(name string, f func(a *Account) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.load(); err != nil {
		return err
	}
	a, ok := s.m[name]
	if !ok {
		return ErrNoUser
	}
	if err := f(a); err != nil {
		return err
	}
	return s.save()
}

func (s *Store) SetPassword(name, pw string) error {
	if err := CheckPassword(pw, name); err != nil {
		return err
	}
	h, err := HashPassword(pw)
	if err != nil {
		return err
	}
	return s.mutate(name, func(a *Account) error {
		a.Hash, a.Failed, a.LockedUntil = h, 0, time.Time{}
		return nil
	})
}

func (s *Store) SetRole(name string, role Role) error {
	if !role.Valid() || role == Manager {
		return errors.New("choose admin, user or viewer (there is one manager)")
	}
	return s.mutate(name, func(a *Account) error {
		if a.Role == Manager {
			return ErrManager
		}
		a.Role = role
		return nil
	})
}

func (s *Store) Unlock(name string) error {
	return s.mutate(name, func(a *Account) error { a.Failed, a.LockedUntil = 0, time.Time{}; return nil })
}

func (s *Store) Remove(name string) error {
	return s.mutate(name, func(a *Account) error {
		if a.Role == Manager {
			return ErrManager
		}
		delete(s.m, name)
		return nil
	})
}

// Login is what Authenticate reports about a successful sign-in.
type Login struct {
	Account    Account
	NewAddress bool // the last successful sign-in came from another address
}

// LockedError is returned (to the audit log, never to the browser) when the account is locked.
type LockedError struct{ Until time.Time }

func (e LockedError) Error() string { return "account locked until " + e.Until.Format(time.RFC3339) }

// Authenticate checks a user name and password. Whatever goes wrong, the caller shows only ErrBadLogin:
// an unknown user, a wrong password and a locked account look the same. The returned error is the real
// reason for the audit log (ErrBadLogin for a wrong password or unknown user, LockedError when locked).
//
// The attempt is counted and saved BEFORE the (slow) hash check, under the lock, and a success is
// re-checked against the lock afterwards. So a burst of parallel guesses cannot all slip past a lock that
// the earlier ones are about to cause: at most MaxFailures guesses can be verified before the account locks.
func (s *Store) Authenticate(name, pw, addr string, now time.Time) (*Login, error) {
	s.mu.Lock()
	_ = s.load()
	a, ok := s.m[name]
	if !ok {
		s.mu.Unlock()
		VerifyPassword(pw, s.dummy) // the same time as a real check
		return nil, ErrBadLogin
	}
	if a.LockedUntil.After(now) {
		until := a.LockedUntil
		s.mu.Unlock()
		VerifyPassword(pw, s.dummy)
		return nil, LockedError{until}
	}
	a.Failed++
	if a.Failed > MaxFailures {
		a.LockedUntil, a.Failed = now.Add(LockFor), 0
		until := a.LockedUntil
		err := s.save()
		s.mu.Unlock()
		VerifyPassword(pw, s.dummy)
		if err != nil {
			return nil, err
		}
		return nil, LockedError{until}
	}
	hash := a.Hash
	if err := s.save(); err != nil {
		s.mu.Unlock()
		return nil, err
	}
	s.mu.Unlock()

	if !VerifyPassword(pw, hash) {
		return nil, ErrBadLogin
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.load(); err != nil {
		return nil, err
	}
	a, ok = s.m[name]
	if !ok {
		return nil, ErrBadLogin
	}
	if a.LockedUntil.After(now) { // locked meanwhile by other guesses: a correct one does not undo it
		return nil, LockedError{a.LockedUntil}
	}
	res := &Login{NewAddress: a.LastAddr != "" && a.LastAddr != addr}
	a.Failed, a.LockedUntil = 0, time.Time{}
	a.LastLogin, a.LastAddr = now.UTC(), addr
	res.Account = *a
	if err := s.save(); err != nil {
		return nil, err
	}
	return res, nil
}
