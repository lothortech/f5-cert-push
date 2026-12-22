package web

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/lothortech/f5-cert-push/gui/internal/users"
)

func TestMenuByRole(t *testing.T) {
	links := func(r users.Role, lab bool) string {
		var l []string
		for _, g := range menu(r, lab, "/") {
			for _, i := range g.Items {
				l = append(l, i.Href)
				if iconPaths[i.Icon] == "" {
					t.Errorf("%s has no icon %q", i.Href, i.Icon)
				}
			}
		}
		return strings.Join(l, " ")
	}
	for _, c := range []struct {
		role users.Role
		lab  bool
		want string
	}{
		{users.Viewer, true, "/ /discover /notifications"},
		{users.User, true, "/ /discover /deploy /certs /backups /rename /notifications /config"},
		{users.Admin, false, "/ /discover /deploy /certs /backups /rename /notifications /config /ssh /users"},
		{users.Manager, true, "/ /discover /deploy /certs /backups /rename /notifications /audit /config /ssh /lab /users /settings"},
	} {
		if got := links(c.role, c.lab); got != c.want {
			t.Errorf("%s: menu is %s, want %s", c.role, got, c.want)
		}
	}
}

// Every page says where it belongs, and nothing in a template needs what the security headers forbid.
func TestTemplatesFitTheLayout(t *testing.T) {
	ents, err := os.ReadDir("templates")
	if err != nil {
		t.Fatal(err)
	}
	none := map[string]bool{"layout": true, "login": true, "error": true, "account": true, "job": true}
	bad := regexp.MustCompile(`(?i)\sstyle=|\son[a-z]+=|<style|<script>|javascript:`)
	for _, e := range ents {
		n := strings.TrimSuffix(e.Name(), ".html")
		if navOf[n] == "" && !none[n] {
			t.Errorf("%s belongs to no menu entry (navOf)", n)
		}
		b, _ := os.ReadFile("templates/" + e.Name())
		if m := bad.Find(b); m != nil {
			t.Errorf("%s: %q is refused by our Content-Security-Policy", n, m)
		}
	}
}

func TestIconsUsedExist(t *testing.T) {
	b, err := os.ReadFile("templates/layout.html")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range regexp.MustCompile(`icon "([a-z]+)"`).FindAllStringSubmatch(string(b), -1) {
		if iconPaths[m[1]] == "" {
			t.Errorf("no icon %q", m[1])
		}
	}
}
