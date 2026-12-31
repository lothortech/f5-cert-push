//go:build !windows

package web

import (
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/lothortech/f5-cert-push/gui/internal/conf"
	"github.com/lothortech/f5-cert-push/gui/internal/sshkey"
)

func TestHAPairs(t *testing.T) {
	a := conf.F5{Name: "a", Host: "10.0.0.1"}
	b := conf.F5{Name: "b", Host: "10.0.0.2"}
	nat := conf.F5{Name: "b", Host: "b.example"} // the same unit under another address
	m := map[string]haUnit{"10.0.0.1": {Device: "dev-a", Peers: []sshkey.Peer{{Name: "dev-b", Addr: "10.0.0.2"}}}}
	if _, miss := haPairs([]conf.F5{a}, m); !reflect.DeepEqual(miss, []missingPeer{{"a", "dev-b", "10.0.0.2"}}) {
		t.Errorf("one unit listed: %+v", miss)
	}
	if p, miss := haPairs([]conf.F5{a, b}, m); len(miss) != 0 || !reflect.DeepEqual(p["a"], []string{"b"}) {
		t.Errorf("both listed: %v %+v", p, miss)
	}
	if _, miss := haPairs([]conf.F5{a, nat}, m); len(miss) != 1 {
		t.Errorf("another address, not tested yet: %+v", miss)
	}
	m["b.example"] = haUnit{Device: "dev-b", Peers: []sshkey.Peer{{Name: "dev-a", Addr: "10.0.0.1"}}}
	p, miss := haPairs([]conf.F5{a, nat}, m)
	if len(miss) != 0 || p["a"][0] != "b" || p["b"][0] != "a" {
		t.Errorf("another address, tested: %v %+v", p, miss)
	}
	h := halfPairs([]Deploy{{Name: "half", Bigips: []Bigip{{Name: "a"}}}, {Name: "full", Bigips: []Bigip{{Name: "a"}, {Name: "b"}}}}, p)
	if !reflect.DeepEqual(h, map[string][]string{"half": {"b"}}) {
		t.Errorf("half pairs: %v", h)
	}
}

func TestMissingUnitIsPointedOut(t *testing.T) {
	e := labSetup(t, true)
	c, tok := user(t, e, "mgr", pwM)
	os.WriteFile(filepath.Join(e.data, "ha.json"), []byte(`{"10.0.0.1":{"device":"dev-a","peers":[{"name":"dev-z","addr":"10.0.0.99"}]}}`), 0o600)
	b := body(mustGet(t, c, e.ts.URL+"/ssh"))
	if !strings.Contains(b, "dev-z</strong> (10.0.0.99)") || !strings.Contains(b, `href="/ssh?add=10.0.0.99#add"`) || !strings.Contains(b, `href="#add">Add a BIG-IP`) {
		t.Errorf("no reminder or button: %s", b)
	}
	if b = body(mustGet(t, c, e.ts.URL+"/ssh?add=10.0.0.99")); !strings.Contains(b, `value="10.0.0.99"`) {
		t.Error("the address is not filled in")
	}
	if b = body(mustGet(t, c, e.ts.URL+"/ssh?add=%22%3Cb")); strings.Contains(b, `<b"`) || strings.Contains(b, "&lt;b") {
		t.Error("something that is not an address was taken over")
	}
	os.WriteFile(filepath.Join(e.data, "ha.json"), []byte(`not json`), 0o600)
	if r := mustGet(t, c, e.ts.URL+"/ssh"); r.StatusCode != 200 {
		t.Errorf("a damaged ha.json: %d", r.StatusCode)
	}
	if b = body(mustGet(t, c, e.ts.URL+"/lab/guide")); !strings.Contains(b, `id="1-build-the-lab"`) || strings.Contains(b, "style=") {
		t.Error("the lab guide does not show")
	}
	r := e.post(t, c, "/config/draft", url.Values{"csrf": {tok}, "bigip": {""}})
	if r.StatusCode >= 400 {
		t.Fatalf("a draft from every BIG-IP: %d", r.StatusCode)
	}
}
