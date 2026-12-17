package web

import (
	"errors"
	"os"
	"sync"
	"time"

	"github.com/lothortech/f5-cert-push/gui/internal/runner"
)

// A plan is the first half of a change: what will be done, decided by the server and kept here, so that the
// second half (the confirm) can only run exactly that, once, for the same user, soon after, and only if the
// dry run (when there is one) came out clean. A browser sends back only the plan's id.
type plan struct {
	ID      string
	User    string
	Action  string // what the confirm runs: deploy, rename, rollback, or "sortwrite" for an upload
	Params  runner.Params
	Summary string
	Expires time.Time
	Ready   bool // a dry run finished clean (plans without a dry run are ready at once)
	Used    bool

	// configuration saves: the whole proposed file, and the checksum of the file it was made from
	Text string
	Sum  string
	Note string // for a restore: which backup

	// uploads
	Name  string
	Dest  string
	Tmp   string   // private scratch folder holding the uploaded files; deleted when the plan ends
	Files []string // the files in Tmp
}

const planLife = 15 * time.Minute

var (
	errNoPlan   = errors.New("that confirmation does not exist or has expired: start again")
	errNotReady = errors.New("the dry run has not finished cleanly: look at its result first")
)

type planStore struct {
	mu sync.Mutex
	m  map[string]*plan
}

func newPlanStore() *planStore { return &planStore{m: map[string]*plan{}} }

func (ps *planStore) sweepLocked(now time.Time) {
	for id, p := range ps.m {
		if now.After(p.Expires) || (p.Used && now.After(p.Expires.Add(-planLife+time.Minute))) {
			if p.Tmp != "" {
				os.RemoveAll(p.Tmp)
			}
			delete(ps.m, id)
		}
	}
}

func (ps *planStore) add(p *plan, now time.Time) {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	ps.sweepLocked(now)
	p.Expires = now.Add(planLife)
	ps.m[p.ID] = p
}

func (ps *planStore) sweep(now time.Time) {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	ps.sweepLocked(now)
}

func (ps *planStore) get(id string, now time.Time) (plan, bool) {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	ps.sweepLocked(now)
	p, ok := ps.m[id]
	if !ok {
		return plan{}, false
	}
	return *p, true
}

func (ps *planStore) ready(id string, ok bool) {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	if p, found := ps.m[id]; found {
		p.Ready = ok
	}
}

// take marks the plan used and returns it; a plan can be confirmed once.
func (ps *planStore) take(id, user string, now time.Time) (plan, error) {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	ps.sweepLocked(now)
	p, ok := ps.m[id]
	if !ok || p.User != user || p.Used {
		return plan{}, errNoPlan
	}
	if !p.Ready {
		return plan{}, errNotReady
	}
	p.Used = true
	return *p, nil
}

// drop forgets a plan and deletes its scratch folder.
func (ps *planStore) drop(id string) {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	if p, ok := ps.m[id]; ok {
		if p.Tmp != "" {
			os.RemoveAll(p.Tmp)
		}
		delete(ps.m, id)
	}
}

// closeAll removes every scratch folder (at shutdown).
func (ps *planStore) closeAll() {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	for id, p := range ps.m {
		if p.Tmp != "" {
			os.RemoveAll(p.Tmp)
		}
		delete(ps.m, id)
	}
}
