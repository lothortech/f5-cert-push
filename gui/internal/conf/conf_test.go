package conf

import (
	"strings"
	"testing"
)

const sample = `# my config
# keep this comment

[defaults]
keep = 4
sync  =  auto
weird thing here

; a semicolon comment
[f5:lab]
host = 10.0.0.1
user = root

# the cert
[cert:c]
cert = /srv/c/cert.pem
key = /srv/c/privkey.pem

[deploy:d]
f5 = lab
f5 = lab2
cert = c
profile = www
`

func TestRoundTripIsExact(t *testing.T) {
	for _, s := range []string{sample, "", "[a:b]\nk=v", strings.ReplaceAll(sample, "\n", "\r\n"), "no newline at end"} {
		got := Parse(s).String()
		want := s
		if s != "" && !strings.HasSuffix(s, "\n") {
			want = s + "\n"
		}
		if got != want {
			t.Errorf("round trip of %q gave %q", s, got)
		}
	}
}

func TestSectionsAndSettings(t *testing.T) {
	secs := Parse(sample).Sections()
	var names []string
	for _, s := range secs {
		names = append(names, s.Name)
	}
	if strings.Join(names, ",") != "defaults,f5:lab,cert:c,deploy:d" {
		t.Fatalf("sections %v", names)
	}
	d := secs[3]
	if len(d.Settings) != 4 || d.Settings[1].Value != "lab2" {
		t.Errorf("deploy settings %+v", d.Settings)
	}
	if secs[0].Settings[1].Key != "sync" || secs[0].Settings[1].Value != "auto" {
		t.Errorf("defaults %+v", secs[0].Settings)
	}
}

func TestSetKeepsEverythingElse(t *testing.T) {
	d := Parse(sample)
	s := d.Sections()[0].Settings[1] // sync  =  auto
	if err := d.SetLine(s.Line, "sync", "no"); err != nil {
		t.Fatal(err)
	}
	want := strings.Replace(sample, "sync  =  auto", "sync  =  no", 1)
	if d.String() != want {
		t.Errorf("got:\n%s", Diff(want, d.String(), "want", "got"))
	}
	// the same value, or the same value without its quotes, changes nothing
	d2 := Parse("[a:b]\nk = \"v\"\n")
	d2.SetLine(2, "k", "v")
	if d2.String() != "[a:b]\nk = \"v\"\n" {
		t.Errorf("a quote-only change altered the file: %q", d2.String())
	}
}

func TestStaleLineIsRefused(t *testing.T) {
	d := Parse(sample)
	if d.SetLine(5, "sync", "no") == nil {
		t.Error("changed the wrong setting")
	}
	if d.SetLine(999, "keep", "1") == nil || d.DeleteLine(1, "keep") == nil {
		t.Error("accepted a bad line number")
	}
	if d.SetLine(5, "keep", "1\nevil = 1") == nil {
		t.Error("accepted a line break in a value")
	}
	if d.String() != sample {
		t.Error("a refused edit changed the file")
	}
}

func TestAddAndDelete(t *testing.T) {
	d := Parse(sample)
	if err := d.Add("f5:lab", "port", "2222"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(d.String(), "user = root\nport = 2222\n\n# the cert\n[cert:c]") {
		t.Errorf("added in the wrong place:\n%s", d.String())
	}
	if err := d.Add("deploy:d", "verify", "10.0.0.5:443"); err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(d.String(), "profile = www\nverify = 10.0.0.5:443\n") {
		t.Errorf("added at the end wrongly:\n%s", d.String())
	}
	if err := d.Add("defaults", "min_days_valid", "7"); err != nil || !strings.Contains(d.String(), "sync  =  auto\nmin_days_valid  =  7\n") {
		t.Errorf("did not copy the spacing: %v\n%s", err, d.String())
	}
	if d.Add("nosuch", "a", "b") == nil || d.Add("defaults", "Bad Key", "b") == nil || d.Add("defaults", "k", "a\r\nb") == nil {
		t.Error("accepted a bad add")
	}
	n := d.Sections()[3].Settings[1]
	if err := d.DeleteLine(n.Line, "f5"); err != nil || strings.Contains(d.String(), "lab2") {
		t.Errorf("delete: %v", err)
	}
}

func TestAddAndRemoveSections(t *testing.T) {
	d := Parse(sample)
	if err := d.AddSection("f5:new"); err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(d.String(), "profile = www\n\n[f5:new]\n") {
		t.Errorf("new section:\n%s", d.String())
	}
	if d.AddSection("f5:new") == nil || d.AddSection("defaults") == nil || d.AddSection("f5 new") == nil || d.AddSection("f5:a]\n[x") == nil {
		t.Error("accepted a bad or duplicate section")
	}
	if err := d.Add("f5:new", "host", "1.2.3.4"); err != nil {
		t.Fatal(err)
	}
	// remove the middle section: its banner comment goes with the NEXT section, the rest is gone
	d = Parse(sample)
	if err := d.RemoveSection("f5:lab"); err != nil {
		t.Fatal(err)
	}
	got := d.String()
	if strings.Contains(got, "10.0.0.1") || strings.Contains(got, "[f5:lab]") || !strings.Contains(got, "# the cert\n[cert:c]") {
		t.Errorf("remove:\n%s", got)
	}
	if !strings.Contains(got, "weird thing here") || !strings.Contains(got, "# my config") {
		t.Errorf("remove took something else:\n%s", got)
	}
	if err := d.RemoveSection("deploy:d"); err != nil || strings.Contains(d.String(), "[deploy:d]") {
		t.Errorf("remove last: %v", err)
	}
	if d.RemoveSection("nosuch") == nil {
		t.Error("removed a section that is not there")
	}
}

func TestDiff(t *testing.T) {
	a, b := "a\nb\nc\nd\ne\nf\ng\nh\n", "a\nb\nc\nX\ne\nf\ng\nh\n"
	got := Diff(a, b, "old", "new")
	if !strings.Contains(got, "- d\n+ X\n") || !strings.Contains(got, "--- old") {
		t.Errorf("diff:\n%s", got)
	}
	if Diff(a, a, "o", "n") != "" {
		t.Error("equal texts gave a diff")
	}
	long := Diff(strings.Repeat("x\n", 20)+"a\n", strings.Repeat("x\n", 20)+"b\n", "o", "n")
	if strings.Count(long, "  x") != 2 {
		t.Errorf("context lines:\n%s", long)
	}
}
