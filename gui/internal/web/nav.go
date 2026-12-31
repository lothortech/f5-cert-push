package web

import (
	"html/template"

	"github.com/lothortech/f5-cert-push/gui/internal/users"
)

// The left menu: which pages a role sees, in which group, and which one is the current page.

type navItem struct {
	Href, Label, Icon string
	Active            bool
}

type navGroup struct {
	Name   string
	Items  []navItem
	Active bool // holds the current page
}

// navOf is the menu entry a page belongs to, by template name. Job pages go by their action instead.
var navOf = map[string]string{
	"dashboard": "/", "discover": "/discover",
	"deploy": "/deploy", "certs": "/certs", "certs-review": "/certs", "certs-done": "/certs",
	"backups": "/backups", "confirm": "/backups", "rename": "/rename",
	"notifications": "/notifications", "notify-settings": "/notifications", "audit": "/audit",
	"config": "/config", "config-raw": "/config", "config-review": "/config", "config-saved": "/config", "config-backups": "/config",
	"ssh": "/ssh", "ssh-key": "/ssh", "ssh-hostkey": "/ssh", "ssh-test": "/ssh",
	"lab": "/lab", "lab-guide": "/lab", "users": "/users", "settings": "/settings",
}

var navOfAction = map[string]string{
	"check": "/", "discover": "/discover", "draft": "/config",
	"dryrun": "/deploy", "deploy": "/deploy", "backups": "/backups", "rollback": "/backups",
	"rename-dry": "/rename", "rename": "/rename",
	"lab-build": "/lab", "lab-reset": "/lab", "lab-remove": "/lab",
}

// menu builds the left menu for a role. It only hides links: every page checks the role itself.
func menu(role users.Role, lab bool, current string) []navGroup {
	all := []struct {
		name  string
		items []navItem
		show  []bool
	}{
		{"Overview", []navItem{{"/", "Dashboard", "dashboard", false}, {"/discover", "Discover", "search", false}},
			[]bool{true, true}},
		{"Manage", []navItem{{"/deploy", "Deploy", "deploy", false}, {"/certs", "Certificates", "cert", false}, {"/backups", "Backups", "backup", false}, {"/rename", "Rename", "rename", false}},
			[]bool{role.CanRun(), role.CanRun(), role.CanRun(), role.CanRun()}},
		{"Monitoring", []navItem{{"/notifications", "Notifications", "bell", false}, {"/audit", "Audit log", "list", false}},
			[]bool{true, role == users.Manager}},
		{"System", []navItem{{"/config", "Configuration", "config", false}, {"/ssh", "SSH keys", "key", false}, {"/lab", "Lab", "lab", false}, {"/users", "Accounts", "users", false}, {"/settings", "Settings", "gear", false}},
			[]bool{role.CanRun(), role.CanEditConfig(), role.CanEditConfig() && lab, role.CanManageUsers(), role == users.Manager}},
	}
	var out []navGroup
	for _, g := range all {
		ng := navGroup{Name: g.name}
		for i, it := range g.items {
			if !g.show[i] {
				continue
			}
			it.Active = it.Href == current
			ng.Active = ng.Active || it.Active
			ng.Items = append(ng.Items, it)
		}
		if len(ng.Items) > 0 {
			out = append(out, ng)
		}
	}
	return out
}

// Our own simple line icons, drawn on a 16x16 grid.
var iconPaths = map[string]string{
	"dashboard": `<rect x="2" y="2" width="5" height="5" rx="1"/><rect x="9" y="2" width="5" height="5" rx="1"/><rect x="2" y="9" width="5" height="5" rx="1"/><rect x="9" y="9" width="5" height="5" rx="1"/>`,
	"search":    `<circle cx="7" cy="7" r="4.5"/><path d="M10.5 10.5 14 14"/>`,
	"deploy":    `<path d="M8 10V2M5 5l3-3 3 3M2.5 10v3.5h11V10"/>`,
	"cert":      `<rect x="2" y="2.5" width="12" height="8" rx="1"/><path d="M4.5 5.5h5M4.5 7.5h3"/><circle cx="11" cy="10" r="2"/><path d="m10 12-.5 2.5 1.5-1 1.5 1L12 12"/>`,
	"backup":    `<path d="M2.5 8a5.5 5.5 0 1 0 1.8-4.1M2.5 2.5V5h2.6M8 5v3l2 1.5"/>`,
	"rename":    `<path d="m10.5 2.5 3 3-8 8h-3v-3zM8.5 4.5l3 3"/>`,
	"bell":      `<path d="M4 11V7a4 4 0 0 1 8 0v4l1 1.5H3zM6.5 14h3"/>`,
	"list":      `<path d="M5.5 4H14M5.5 8H14M5.5 12H14M2.5 4h.01M2.5 8h.01M2.5 12h.01"/>`,
	"config":    `<path d="M2 4.5h6M12 4.5h2M2 11.5h2M8 11.5h6"/><circle cx="10" cy="4.5" r="1.8"/><circle cx="6" cy="11.5" r="1.8"/>`,
	"key":       `<circle cx="5" cy="11" r="2.8"/><path d="m7 9 6.5-6.5M11 5l2 2M9.5 6.5l1.2 1.2"/>`,
	"lab":       `<path d="M6 2h4M6.8 2v4.2L3 12.6A1 1 0 0 0 3.9 14h8.2a1 1 0 0 0 .9-1.4L9.2 6.2V2M5 10h6"/>`,
	"users":     `<circle cx="6" cy="5.5" r="2.5"/><path d="M1.5 13.5c0-2.5 2-4 4.5-4s4.5 1.5 4.5 4M10.5 3.2a2.5 2.5 0 0 1 0 4.6M12 9.9c1.6.6 2.5 1.9 2.5 3.6"/>`,
	"gear":      `<circle cx="8" cy="8" r="2.2"/><path d="M8 1.8v2M8 12.2v2M1.8 8h2M12.2 8h2M3.6 3.6 5 5M11 11l1.4 1.4M12.4 3.6 11 5M5 11l-1.4 1.4"/>`,
	"menu":      `<path d="M2 4h12M2 8h12M2 12h12"/>`,
	"user":      `<circle cx="8" cy="5.5" r="2.7"/><path d="M2.8 14c0-2.8 2.2-4.4 5.2-4.4s5.2 1.6 5.2 4.4"/>`,
	"help":      `<circle cx="8" cy="8" r="6"/><path d="M6.2 6.2a1.8 1.8 0 1 1 2.6 1.6c-.5.3-.8.6-.8 1.2M8 11.4h.01"/>`,
	"sun":       `<circle cx="8" cy="8" r="2.8"/><path d="M8 1.5v1.6M8 12.9v1.6M1.5 8h1.6M12.9 8h1.6M3.4 3.4l1.1 1.1M11.5 11.5l1.1 1.1M12.6 3.4l-1.1 1.1M4.5 11.5l-1.1 1.1"/>`,
	"moon":      `<path d="M13.5 9.5A6 6 0 0 1 6.5 2.5 6 6 0 1 0 13.5 9.5z"/>`,
	"system":    `<rect x="2" y="2.5" width="12" height="8.5" rx="1"/><path d="M5.5 14h5M8 11v3"/>`,
	"logo":      `<path d="M8 1.8 13 3.7v4c0 3.2-2.1 5.4-5 6.5-2.9-1.1-5-3.3-5-6.5v-4z"/><path d="M8 10.8V5.5M5.9 7.5 8 5.4l2.1 2.1"/>`,
}

func icon(name string) template.HTML {
	return template.HTML(`<svg class="icon" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">` + iconPaths[name] + `</svg>`) // #nosec G203: constants above, never input
}
