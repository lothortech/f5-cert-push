// Package conf edits the tool's configuration file without disturbing it: every line the caller does not
// change comes back byte for byte (comments, blank lines, order, spacing, settings it does not know). It
// does not decide what is valid; the tool's own --validate does that, so the two can never disagree.
package conf

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

type kind int

const (
	other   kind = iota // blank lines, comments, anything unrecognised
	header              // [section]
	setting             // key = value
)

type line struct {
	text string
	kind kind
	sect string // the section a header or a setting belongs to ("" before the first header)
	key  string
	val  string
}

// Doc is a configuration file held as lines.
type Doc struct {
	lines []line
	crlf  bool
}

// Setting is one "key = value" line, with where it is.
type Setting struct {
	Line  int // 1-based line number in the file as it is now
	Key   string
	Value string
}

// Section is a [header] and its settings.
type Section struct {
	Name     string // "defaults", "f5:lab", "deploy:www"
	Line     int
	Settings []Setting
}

var (
	headerRx = regexp.MustCompile(`^\s*\[([^\]]*)\]\s*$`)
	kvRx     = regexp.MustCompile(`^(\s*)([A-Za-z0-9_]+)(\s*=\s*)(.*?)\s*$`)
	// SectionRx is what a section header may hold; the tool decides which kinds exist.
	SectionRx = regexp.MustCompile(`^(defaults|[a-z0-9]+:[A-Za-z0-9][A-Za-z0-9._-]{0,63})$`)
	keyRx     = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
)

// Checksum is what the page remembers about the file it showed, to refuse a save over a changed file.
func Checksum(text string) string {
	h := sha256.Sum256([]byte(text))
	return hex.EncodeToString(h[:])
}

// Parse reads text. Nothing can fail: a line it does not understand is kept as it is.
func Parse(text string) *Doc {
	d := &Doc{crlf: strings.Contains(text, "\r\n")}
	if d.crlf {
		text = strings.ReplaceAll(text, "\r\n", "\n")
	}
	text = strings.TrimSuffix(text, "\n")
	if text == "" && !strings.HasPrefix(text, "\n") {
		return d
	}
	sect := ""
	for _, t := range strings.Split(text, "\n") {
		l := line{text: t, kind: other, sect: sect}
		trim := strings.TrimSpace(t)
		switch {
		case trim == "" || strings.HasPrefix(trim, "#") || strings.HasPrefix(trim, ";"):
		case headerRx.MatchString(t):
			sect = strings.TrimSpace(headerRx.FindStringSubmatch(t)[1])
			l.kind, l.sect = header, sect
		default:
			if m := kvRx.FindStringSubmatch(t); m != nil {
				l.kind, l.key, l.val = setting, m[2], m[4]
			}
		}
		d.lines = append(d.lines, l)
	}
	return d
}

// String is the file as text, every untouched line exactly as it was read.
func (d *Doc) String() string {
	if len(d.lines) == 0 {
		return ""
	}
	nl := "\n"
	if d.crlf {
		nl = "\r\n"
	}
	var b strings.Builder
	for _, l := range d.lines {
		b.WriteString(l.text)
		b.WriteString(nl)
	}
	return b.String()
}

// Sections lists the sections in file order. Settings that come before any header are not listed.
func (d *Doc) Sections() []Section {
	var out []Section
	for i, l := range d.lines {
		switch l.kind {
		case header:
			out = append(out, Section{Name: l.sect, Line: i + 1})
		case setting:
			if len(out) > 0 && l.sect == out[len(out)-1].Name {
				s := &out[len(out)-1]
				s.Settings = append(s.Settings, Setting{Line: i + 1, Key: l.key, Value: unquote(l.val)})
			}
		}
	}
	return out
}

func unquote(v string) string {
	if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
		return v[1 : len(v)-1]
	}
	return v
}

// CheckValue refuses what could not be one setting on one line. The tool's validation does the rest.
func CheckValue(v string) error {
	for _, r := range v {
		if r < 0x20 || r == 0x7f {
			return errors.New("a value cannot contain a line break or a control character")
		}
	}
	return nil
}

// SetLine changes the value of the setting on line n (1-based) and keeps its key and spacing. It refuses a
// line that is not a setting, so a stale form can never change something else.
func (d *Doc) SetLine(n int, key, value string) error {
	if n < 1 || n > len(d.lines) || d.lines[n-1].kind != setting || d.lines[n-1].key != key {
		return fmt.Errorf("line %d is not the setting %q any more", n, key)
	}
	if err := CheckValue(value); err != nil {
		return err
	}
	l := &d.lines[n-1]
	if unquote(l.val) == value && l.val == value {
		return nil
	}
	if unquote(l.val) == value && l.val != value {
		return nil // only the quoting differed: keep the file as it is
	}
	m := kvRx.FindStringSubmatch(l.text)
	l.text = m[1] + m[2] + m[3] + value
	l.val = value
	return nil
}

// DeleteLine removes the setting on line n (1-based), with the same refusal as SetLine.
func (d *Doc) DeleteLine(n int, key string) error {
	if n < 1 || n > len(d.lines) || d.lines[n-1].kind != setting || d.lines[n-1].key != key {
		return fmt.Errorf("line %d is not the setting %q any more", n, key)
	}
	d.lines = append(d.lines[:n-1], d.lines[n:]...)
	return nil
}

// sectionRange gives the header index and the index after the section's last line.
func (d *Doc) sectionRange(name string) (int, int, bool) {
	start := -1
	for i, l := range d.lines {
		if l.kind != header {
			continue
		}
		if start >= 0 {
			return start, i, true
		}
		if l.sect == name {
			start = i
		}
	}
	if start >= 0 {
		return start, len(d.lines), true
	}
	return 0, 0, false
}

// Add appends the setting to the end of its section: after the last setting there, else straight after the
// header. The new line copies the spacing of the section's last setting.
func (d *Doc) Add(sect, key, value string) error {
	if !keyRx.MatchString(key) {
		return fmt.Errorf("%q is not a setting name", key)
	}
	if err := CheckValue(value); err != nil {
		return err
	}
	s, e, ok := d.sectionRange(sect)
	if !ok {
		return fmt.Errorf("no section [%s]", sect)
	}
	at, sep := s+1, " = "
	for i := s + 1; i < e; i++ {
		if d.lines[i].kind == setting {
			at = i + 1
			if m := kvRx.FindStringSubmatch(d.lines[i].text); m != nil {
				sep = m[3]
			}
		}
	}
	nl := line{text: key + sep + value, kind: setting, sect: sect, key: key, val: value}
	d.lines = append(d.lines[:at], append([]line{nl}, d.lines[at:]...)...)
	return nil
}

// AddSection appends an empty section at the end of the file, after a blank line.
func (d *Doc) AddSection(name string) error {
	if !SectionRx.MatchString(name) || name == "defaults" {
		return fmt.Errorf("%q is not a section name (use kind:name, for example f5:lab)", name)
	}
	for _, s := range d.Sections() {
		if s.Name == name {
			return fmt.Errorf("[%s] already exists", name)
		}
	}
	if n := len(d.lines); n > 0 && strings.TrimSpace(d.lines[n-1].text) != "" {
		d.lines = append(d.lines, line{text: "", kind: other, sect: d.lines[n-1].sect})
	}
	d.lines = append(d.lines, line{text: "[" + name + "]", kind: header, sect: name})
	return nil
}

// RemoveSection deletes a section with its settings and the comments inside it. A comment block that
// introduces the next section (it follows a blank line) is kept for that section.
func (d *Doc) RemoveSection(name string) error {
	s, e, ok := d.sectionRange(name)
	if !ok {
		return fmt.Errorf("no section [%s]", name)
	}
	keepFrom := e
	if e < len(d.lines) { // a following section: keep the banner above it
		i := e
		for i-1 > s && d.lines[i-1].kind == other && strings.TrimSpace(d.lines[i-1].text) != "" {
			i--
		}
		if i-1 > s && strings.TrimSpace(d.lines[i-1].text) == "" || i == e {
			keepFrom = i
		}
	}
	// also take the blank line that separated this section from the one before it, when it ends the text
	d.lines = append(d.lines[:s], d.lines[keepFrom:]...)
	return nil
}

// Diff is a unified-style diff of two texts, with 2 lines of context; "" when they are equal.
func Diff(a, b, nameA, nameB string) string {
	if a == b {
		return ""
	}
	x, y := splitLines(a), splitLines(b)
	// longest common subsequence table: configuration files are small
	n, m := len(x), len(y)
	lcs := make([][]int, n+1)
	for i := range lcs {
		lcs[i] = make([]int, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if x[i] == y[j] {
				lcs[i][j] = lcs[i+1][j+1] + 1
			} else if lcs[i+1][j] >= lcs[i][j+1] {
				lcs[i][j] = lcs[i+1][j]
			} else {
				lcs[i][j] = lcs[i][j+1]
			}
		}
	}
	type op struct {
		c byte
		t string
	}
	var ops []op
	i, j := 0, 0
	for i < n && j < m {
		switch {
		case x[i] == y[j]:
			ops = append(ops, op{' ', x[i]})
			i++
			j++
		case lcs[i+1][j] >= lcs[i][j+1]:
			ops = append(ops, op{'-', x[i]})
			i++
		default:
			ops = append(ops, op{'+', y[j]})
			j++
		}
	}
	for ; i < n; i++ {
		ops = append(ops, op{'-', x[i]})
	}
	for ; j < m; j++ {
		ops = append(ops, op{'+', y[j]})
	}
	const ctx = 2
	show := make([]bool, len(ops))
	for k, o := range ops {
		if o.c != ' ' {
			for d := -ctx; d <= ctx; d++ {
				if k+d >= 0 && k+d < len(ops) {
					show[k+d] = true
				}
			}
		}
	}
	var b2 strings.Builder
	fmt.Fprintf(&b2, "--- %s\n+++ %s\n", nameA, nameB)
	gap := false
	for k, o := range ops {
		if !show[k] {
			gap = true
			continue
		}
		if gap && b2.Len() > 0 {
			b2.WriteString("...\n")
		}
		gap = false
		b2.WriteString(string(o.c) + " " + o.t + "\n")
	}
	return b2.String()
}

func splitLines(s string) []string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.TrimSuffix(s, "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

// F5 is what the tool's configuration says about one BIG-IP, for the key wizard.
type F5 struct {
	Name       string
	Host       string
	Port       int
	User       string
	SSHKey     string
	KnownHosts string // the [f5:] setting, else [defaults], else ""
}

// F5s lists the [f5:NAME] sections with their connection settings (the tool's defaults filled in).
func (d *Doc) F5s() []F5 {
	secs := d.Sections()
	def := map[string]string{}
	for _, s := range secs {
		if s.Name == "defaults" {
			for _, st := range s.Settings {
				def[st.Key] = st.Value
			}
		}
	}
	var out []F5
	for _, s := range secs {
		name, ok := strings.CutPrefix(s.Name, "f5:")
		if !ok {
			continue
		}
		f := F5{Name: name, Port: 22, User: "root", KnownHosts: def["known_hosts_file"]}
		for _, st := range s.Settings {
			switch st.Key {
			case "host":
				f.Host = st.Value
			case "port":
				if n, err := strconv.Atoi(st.Value); err == nil && n > 0 && n < 65536 {
					f.Port = n
				}
			case "user":
				f.User = st.Value
			case "ssh_key":
				f.SSHKey = st.Value
			case "known_hosts_file":
				f.KnownHosts = st.Value
			}
		}
		out = append(out, f)
	}
	return out
}
