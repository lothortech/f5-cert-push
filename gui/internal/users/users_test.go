package users

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPasswordPolicy(t *testing.T) {
	bad := map[string]string{
		"short":                     "too short",
		"password1234567":           "common word plus digits",
		"Password!Password":         "repeated common word",
		"qwertyuiopasdf":            "keyboard sequence",
		"12345678901234":            "number sequence",
		"aaaaaaaaaaaaaaaa":          "one character",
		"abababababababab":          "repeated pattern",
		"bob-stevens-2026!!":        "contains the user name",
		"letmeinletmeinletmein":     "repeated common word",
		"correcthorsebatterystaple": "famous phrase",
		"f5certpush1234":            "product name",
		"12345\x00678901234567":     "control character",
	}
	for pw, why := range bad {
		if err := CheckPassword(pw, "bob-stevens"); err == nil {
			t.Errorf("%q (%s) was accepted", pw, why)
		}
	}
	good := []string{
		"a long phrase of my own", "Tr0ub4dor&3-and-more", "пароль-длиннее-четырнадцати", "x9$Lq2#mZ7!vB4",
		"    spaces are allowed    ", "emoji 😀 are fine too ok",
	}
	for _, pw := range good {
		if err := CheckPassword(pw, "bob"); err != nil {
			t.Errorf("%q was refused: %v", pw, err)
		}
	}
}

func TestHashRoundTrip(t *testing.T) {
	h, err := HashPassword("a long phrase of my own")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$v=19$m=65536,t=3,p=2$") {
		t.Fatalf("unexpected hash format: %s", h)
	}
	if !VerifyPassword("a long phrase of my own", h) {
		t.Error("the right password was refused")
	}
	if VerifyPassword("a long phrase of my owN", h) {
		t.Error("a wrong password was accepted")
	}
	h2, _ := HashPassword("a long phrase of my own")
	if h == h2 {
		t.Error("two hashes of one password are identical (no salt)")
	}
	for _, junk := range []string{"", "plain", "$argon2id$v=19$m=999999999,t=3,p=2$AAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAA", "$bcrypt$x$y$z$w"} {
		if VerifyPassword("x", junk) {
			t.Errorf("junk hash accepted: %q", junk)
		}
	}
}

func open(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "users.json"))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

const pw1 = "first long password here"
const pw2 = "second long password here"

func TestRolesAndManager(t *testing.T) {
	s := open(t)
	if err := s.Add("alice", Admin, pw1); err == nil {
		t.Error("the first account must be the manager")
	}
	if err := s.Add("mgr", Manager, pw1); err != nil {
		t.Fatal(err)
	}
	if err := s.Add("mgr2", Manager, pw1); err == nil {
		t.Error("a second manager was allowed")
	}
	if err := s.Add("mgr", User, pw1); !errors.Is(err, ErrExists) {
		t.Errorf("duplicate: %v", err)
	}
	if err := s.Add("bob", User, "short"); err == nil {
		t.Error("a weak password was accepted")
	}
	for _, n := range []string{"bob", "ünï çödé \"quoted\" <tag>", "x"} {
		if err := s.Add(n, Viewer, pw2); err != nil {
			t.Errorf("name %q: %v", n, err)
		}
	}
	if err := s.Add("bad\nname", User, pw1); err == nil {
		t.Error("a control character in the name was accepted")
	}
	if err := s.Remove("mgr"); !errors.Is(err, ErrManager) {
		t.Errorf("removing the manager: %v", err)
	}
	if err := s.SetRole("mgr", User); !errors.Is(err, ErrManager) {
		t.Errorf("demoting the manager: %v", err)
	}
	if err := s.SetRole("bob", Admin); err != nil {
		t.Fatal(err)
	}
	if a, _ := s.Get("bob"); !a.Role.CanManageUsers() || !a.Role.CanRun() {
		t.Error("an admin can add accounts and run actions")
	}
	if err := s.SetRole("bob", Viewer); err != nil {
		t.Fatal(err)
	}
	if a, _ := s.Get("bob"); a.Role.CanRun() || a.Role.CanManageUsers() {
		t.Error("a viewer is read-only")
	}
	if err := s.Remove("bob"); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Get("bob"); ok {
		t.Error("removed user still exists")
	}
}

func TestLoginLockoutAndNewAddress(t *testing.T) {
	s := open(t)
	_ = s.Add("mgr", Manager, pw1)
	now := time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC)

	if _, err := s.Authenticate("nobody", pw1, "1.1.1.1", now); !errors.Is(err, ErrBadLogin) {
		t.Errorf("unknown user: %v", err)
	}
	l, err := s.Authenticate("mgr", pw1, "10.0.0.1", now)
	if err != nil || l.NewAddress {
		t.Fatalf("first login: %v new=%v", err, l != nil && l.NewAddress)
	}
	l, err = s.Authenticate("mgr", pw1, "10.0.0.2", now)
	if err != nil || !l.NewAddress {
		t.Fatalf("login from a new address not flagged: %v", err)
	}
	for i := 0; i < MaxFailures; i++ {
		if _, err := s.Authenticate("mgr", "wrong wrong wrong", "10.0.0.3", now); !errors.Is(err, ErrBadLogin) {
			t.Fatalf("failure %d: %v", i, err)
		}
	}
	var le LockedError
	if _, err := s.Authenticate("mgr", pw1, "10.0.0.2", now.Add(time.Minute)); !errors.As(err, &le) {
		t.Fatalf("the right password must be refused after %d failures: %v", MaxFailures, err)
	}
	if _, err := s.Authenticate("mgr", pw1, "10.0.0.2", now.Add(time.Minute+LockFor-time.Second)); !errors.As(err, &le) {
		t.Fatalf("still locked: %v", err)
	}
	if _, err := s.Authenticate("mgr", pw1, "10.0.0.2", now.Add(time.Minute+LockFor+time.Second)); err != nil {
		t.Errorf("the lock should have expired: %v", err)
	}
	// a success resets the count; unlock by hand also works
	for i := 0; i < MaxFailures; i++ {
		s.Authenticate("mgr", "wrong wrong wrong", "x", now)
	}
	if err := s.Unlock("mgr"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Authenticate("mgr", pw1, "10.0.0.2", now); err != nil {
		t.Errorf("after unlock: %v", err)
	}
}

func TestPasswordChangeAndSharedFile(t *testing.T) {
	s := open(t)
	_ = s.Add("mgr", Manager, pw1)
	now := time.Now()
	// a second handle on the same file (the CLI while the server runs) sees changes both ways
	s2, _ := Open(s.path)
	if err := s2.SetPassword("mgr", pw2); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Authenticate("mgr", pw1, "a", now); err == nil {
		t.Error("the old password still works")
	}
	if _, err := s.Authenticate("mgr", pw2, "a", now); err != nil {
		t.Errorf("the new password is refused: %v", err)
	}
	if err := s2.SetPassword("mgr", "short"); err == nil {
		t.Error("a weak password was accepted by SetPassword")
	}
}
