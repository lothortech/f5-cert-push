package web

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"

	"github.com/lothortech/f5-cert-push/gui/internal/conf"
	"github.com/lothortech/f5-cert-push/gui/internal/sshkey"
)

// The reminder about HA pairs. The tool wants both units of a pair in the configuration: it changes the active
// one, synchronises, and checks the standby. The login test sees which devices a unit shares a sync-failover
// group with; that is kept here (DATA/ha.json) so the pages can say when the other unit is missing.

// haUnit is what a login test saw, kept under the unit's address in the configuration.
type haUnit struct {
	Device string        `json:"device"`
	Peers  []sshkey.Peer `json:"peers,omitempty"`
}

var haMu sync.Mutex

func (s *Server) haPath() string { return filepath.Join(s.DataDir, "ha.json") }

func (s *Server) loadHA() map[string]haUnit {
	m := map[string]haUnit{}
	if b, err := os.ReadFile(s.haPath()); err == nil {
		json.Unmarshal(b, &m) // a damaged file only costs the reminder
	}
	if m == nil {
		m = map[string]haUnit{}
	}
	return m
}

// learnHA keeps what a login test saw. A unit that did not name itself told us nothing, so nothing changes.
func (s *Server) learnHA(host string, r *sshkey.Report) {
	if r == nil || r.Device == "" {
		return
	}
	haMu.Lock()
	defer haMu.Unlock()
	m := s.loadHA()
	m[host] = haUnit{Device: r.Device, Peers: r.Peers}
	b, err := json.Marshal(m)
	if err != nil {
		return
	}
	tmp := s.haPath() + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		os.Rename(tmp, s.haPath())
	}
}

// missingPeer is a unit of a pair that the configuration does not list.
type missingPeer struct {
	Unit string // the [f5:] name of the unit that is listed
	Peer string // the other one's device name
	Addr string // its management address, if the BIG-IP told us
}

// haPairs matches the configured BIG-IPs with what was learned: the other units each one is paired with, by their
// name in the configuration, and those that are not in it. A unit can be listed under another address than the one
// the BIG-IP gives (a name, NAT), so its device name counts too, once its own login test has run.
func haPairs(f5s []conf.F5, m map[string]haUnit) (pairs map[string][]string, missing []missingPeer) {
	pairs = map[string][]string{}
	seen := map[string]bool{}
	for _, f := range f5s {
		for _, p := range m[f.Host].Peers {
			found := ""
			for _, g := range f5s {
				if g.Name != f.Name && (g.Host == p.Addr || m[g.Host].Device == p.Name) {
					found = g.Name
					break
				}
			}
			switch {
			case found != "":
				pairs[f.Name] = append(pairs[f.Name], found)
			case !seen[p.Name]:
				seen[p.Name] = true
				missing = append(missing, missingPeer{Unit: f.Name, Peer: p.Name, Addr: p.Addr})
			}
		}
	}
	return pairs, missing
}

// halfPairs says which other units of a pair each deployment leaves out, by the deployment's name.
func halfPairs(deps []Deploy, pairs map[string][]string) map[string][]string {
	out := map[string][]string{}
	for _, d := range deps {
		has := map[string]bool{}
		for _, b := range d.Bigips {
			has[b.Name] = true
		}
		for _, b := range d.Bigips {
			for _, p := range pairs[b.Name] {
				if !has[p] {
					has[p] = true
					out[d.Name] = append(out[d.Name], p)
				}
			}
		}
	}
	return out
}
