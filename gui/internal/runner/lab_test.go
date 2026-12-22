package runner

import (
	"strings"
	"testing"
)

func TestLabArgs(t *testing.T) {
	base := LabTarget{Host: "10.0.0.1", Peer: "10.0.0.2", Port: 22, User: "root", Key: "/k/tool", KnownHosts: "/k/known_hosts", Out: "/d/lab"}
	cases := []struct {
		op   string
		t    func(*LabTarget)
		want string // "" = refused
	}{
		{LabBuild, func(*LabTarget) {}, "build-lab.sh --yes --batch --host 10.0.0.1 --peer 10.0.0.2 --port 22 --user root --key /k/tool --known-hosts /k/known_hosts --no-tool-key --out /d/lab"},
		{LabBuild, func(t *LabTarget) { t.Peer = ""; t.VSIPs = []string{"10.1.1.1", "10.1.1.2", "10.1.1.3"} }, "build-lab.sh --yes --batch --host 10.0.0.1 --port 22 --user root --key /k/tool --known-hosts /k/known_hosts --no-tool-key --out /d/lab --vs-ips 10.1.1.1,10.1.1.2,10.1.1.3"},
		{LabReset, func(*LabTarget) {}, "remove-lab.sh --yes --batch --host 10.0.0.1 --peer 10.0.0.2 --port 22 --user root --key /k/tool --known-hosts /k/known_hosts --reset"},
		{LabRemove, func(*LabTarget) {}, "remove-lab.sh --yes --batch --host 10.0.0.1 --peer 10.0.0.2 --port 22 --user root --key /k/tool --known-hosts /k/known_hosts --key-comment  --local /d/lab"},
		{LabRemove, func(t *LabTarget) { t.Out = "" }, "remove-lab.sh --yes --batch --host 10.0.0.1 --peer 10.0.0.2 --port 22 --user root --key /k/tool --known-hosts /k/known_hosts --key-comment "},
		{LabBuild, func(t *LabTarget) { t.Host = "-oProxyCommand=x" }, ""},
		{LabBuild, func(t *LabTarget) { t.Peer = t.Host }, ""},
		{LabBuild, func(t *LabTarget) { t.Port = 0 }, ""},
		{LabBuild, func(t *LabTarget) { t.User = "root;id" }, ""},
		{LabBuild, func(t *LabTarget) { t.Key = "relative" }, ""},
		{LabBuild, func(t *LabTarget) { t.KnownHosts = "/a/../b" }, ""},
		{LabBuild, func(t *LabTarget) { t.Out = "" }, ""},
		{LabBuild, func(t *LabTarget) { t.VSIPs = []string{"10.1.1.1", "10.1.1.2"} }, ""},
		{LabBuild, func(t *LabTarget) { t.VSIPs = []string{"10.1.1.1", "10.1.1.2", "::1"} }, ""},
		{LabBuild, func(t *LabTarget) { t.VSIPs = []string{"10.1.1.1", "10.1.1.2", "010.1.1.3"} }, ""},
		{"wipe", func(*LabTarget) {}, ""},
	}
	for i, c := range cases {
		tt := base
		c.t(&tt)
		s, a, err := labArgs(c.op, tt)
		got := ""
		if err == nil {
			got = s + " " + strings.Join(a, " ")
		}
		if got != c.want {
			t.Errorf("case %d (%s):\n got %q\nwant %q", i, c.op, got, c.want)
		}
	}
}
