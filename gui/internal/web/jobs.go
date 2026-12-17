package web

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Job is one action run for a signed-in user. It runs in the background; the page for it refreshes until
// it is done.
type Job struct {
	ID       string
	Action   string
	Target   string
	User     string
	Started  time.Time
	Finished time.Time
	Done     bool
	ExitCode int
	TimedOut bool
	Env      *Envelope // what the tool reported, when it gave valid JSON
	Stderr   string
	Err      string // the tool could not be run, or the request was refused
}

type jobStore struct {
	mu   sync.Mutex
	jobs map[string]*Job
	ord  []string
}

const keepJobs = 50

func newJobStore() *jobStore { return &jobStore{jobs: map[string]*Job{}} }

func (js *jobStore) add(j *Job) {
	js.mu.Lock()
	defer js.mu.Unlock()
	js.jobs[j.ID] = j
	js.ord = append(js.ord, j.ID)
	for len(js.ord) > keepJobs {
		delete(js.jobs, js.ord[0])
		js.ord = js.ord[1:]
	}
}

func (js *jobStore) get(id string) (Job, bool) {
	js.mu.Lock()
	defer js.mu.Unlock()
	j, ok := js.jobs[id]
	if !ok {
		return Job{}, false
	}
	return *j, true
}

func (js *jobStore) update(id string, f func(j *Job)) {
	js.mu.Lock()
	defer js.mu.Unlock()
	if j, ok := js.jobs[id]; ok {
		f(j)
	}
}

// start runs an action in the background and returns the job. The refusal errors (busy, bad name) come
// back at once, before a job exists.
func (s *Server) startJob(user, action, target string) (*Job, error) {
	// a refused request (bad name, a slow action already running) is reported now, not after the redirect
	if err := s.Runner.Precheck(action, target); err != nil {
		return nil, err
	}
	j := &Job{ID: randToken()[:16], Action: action, Target: target, User: user, Started: s.now().UTC()}
	s.jobs.add(j)
	go func() {
		res, err := s.Runner.Run(context.Background(), action, target)
		s.jobs.update(j.ID, func(j *Job) {
			j.Finished, j.Done = s.now().UTC(), true
			if err != nil {
				j.Err = err.Error()
				return
			}
			j.ExitCode, j.TimedOut, j.Stderr = res.ExitCode, res.TimedOut, trimText(res.Stderr, 20000)
			var env Envelope
			if json.Unmarshal(res.Stdout, &env) == nil && env.Schema == 1 {
				j.Env = &env
			}
		})
		s.audit.log("job.done", user, "", action+" "+target)
		if action == "check" {
			if jj, ok := s.jobs.get(j.ID); ok {
				s.saveLastCheck(&jj)
			}
		}
	}()
	return j, nil
}

func trimText(s string, n int) string {
	if len(s) > n {
		return s[:n] + "\n[... cut ...]"
	}
	return s
}

// lastCheck is the newest finished check, kept across restarts in the data folder.
func (s *Server) lastCheckPath() string { return filepath.Join(s.DataDir, "last-check.json") }

func (s *Server) saveLastCheck(j *Job) {
	if j.Env == nil {
		return
	}
	b, err := json.Marshal(j)
	if err != nil {
		return
	}
	tmp := s.lastCheckPath() + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		os.Rename(tmp, s.lastCheckPath())
	}
}

func (s *Server) loadLastCheck() *Job {
	b, err := os.ReadFile(s.lastCheckPath())
	if err != nil {
		return nil
	}
	var j Job
	if json.Unmarshal(b, &j) != nil {
		return nil
	}
	return &j
}

// recentRuns reads the newest run records from the tool's records folder, as far as the service account
// may read them.
func recentRuns(dir string, n int) []RunRecord {
	ents, err := os.ReadDir(filepath.Join(dir, "_runs"))
	if err != nil {
		return nil
	}
	var names []string
	for _, e := range ents {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
			names = append(names, e.Name())
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(names)))
	var out []RunRecord
	for _, nm := range names {
		if len(out) >= n {
			break
		}
		b, err := os.ReadFile(filepath.Join(dir, "_runs", nm))
		if err != nil {
			continue
		}
		var r RunRecord
		if json.Unmarshal(b, &r) == nil && r.Schema == 1 {
			out = append(out, r)
		}
	}
	return out
}
