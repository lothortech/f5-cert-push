package web

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/lothortech/f5-cert-push/gui/internal/runner"
)

// liveBuf collects what the tool prints while it runs, so the page can show it before the run ends.
type liveBuf struct {
	mu sync.Mutex
	b  []byte
}

const liveMax = 128 << 10

func (l *liveBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if room := liveMax - len(l.b); room > 0 {
		if len(p) > room {
			p = p[:room]
		}
		l.b = append(l.b, p...)
	}
	return len(p), nil
}

func (l *liveBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return string(l.b)
}

// Job is one action run for a signed-in user. It runs in the background; the page for it refreshes until
// it is done.
type Job struct {
	ID       string
	Action   string
	Params   runner.Params
	User     string
	PlanID   string // set when this job is the dry run of a plan the user may confirm
	Started  time.Time
	Finished time.Time
	Done     bool
	ExitCode int
	TimedOut bool
	Env      *Envelope // what the tool reported, when it gave valid JSON
	Stderr   string
	Live     string // the tool's text so far (a snapshot, filled in by get)
	Err      string // the tool could not be run, or the request was refused

	live *liveBuf
	fin  chan struct{} // closed when the job and everything that follows from it is finished
}

// Title is a short description for the page.
func (j Job) Title() string {
	p := j.Params
	switch j.Action {
	case "check":
		return "Check every deployment"
	case "discover":
		return "Discover " + p["bigip"]
	case "dryrun":
		return "Dry run of " + p["dep"]
	case "deploy":
		return "Deploy " + p["dep"]
	case "backups":
		return "Backups of " + p["dep"]
	case "rollback":
		return "Roll back " + p["dep"] + " to " + p["set"]
	case "rename-dry":
		return "Dry run: rename " + p["from"] + " to " + p["to"] + " on " + p["bigip"]
	case "rename":
		return "Rename " + p["from"] + " to " + p["to"] + " on " + p["bigip"]
	case "lab-build":
		return "Build the lab on " + labWhere(p)
	case "lab-reset":
		return "Reset the lab on " + labWhere(p)
	case "lab-remove":
		return "Remove the lab from " + labWhere(p)
	}
	return j.Action
}

// IsLab reports whether the job runs one of the lab scripts (text output, no JSON).
func (j Job) IsLab() bool { return strings.HasPrefix(j.Action, "lab-") }

func labWhere(p runner.Params) string {
	if p["standby"] != "" {
		return p["bigip"] + " and " + p["standby"]
	}
	return p["bigip"]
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
	cp := *j
	if j.live != nil {
		cp.Live = trimText(j.live.String(), 20000)
	}
	return cp, true
}

func (js *jobStore) update(id string, f func(j *Job)) {
	js.mu.Lock()
	defer js.mu.Unlock()
	if j, ok := js.jobs[id]; ok {
		f(j)
	}
}

// startJob runs an action in the background and returns the job. A refused request (bad parameter, a run
// of that kind already in progress) comes back at once, before a job exists.
func (s *Server) startJob(user, action string, p runner.Params, planID string) (*Job, error) {
	if err := s.Runner.Precheck(action, p); err != nil {
		return nil, err
	}
	return s.launch(user, action, p, planID, func(live *liveBuf) (*runner.Result, error) {
		return s.Runner.Run(context.Background(), action, p, live)
	}, nil), nil
}

// startLabJob runs a lab script in the background, like startJob; after is called with its exit code (-1
// when it could not be run) once it has finished.
func (s *Server) startLabJob(user, op string, p runner.Params, t runner.LabTarget, after func(exit int)) (*Job, error) {
	if err := s.Runner.LabPrecheck(op, t); err != nil {
		return nil, err
	}
	return s.launch(user, "lab-"+op, p, "", func(live *liveBuf) (*runner.Result, error) {
		return s.Runner.Lab(context.Background(), op, t, live)
	}, after), nil
}

func (s *Server) launch(user, action string, p runner.Params, planID string, run func(*liveBuf) (*runner.Result, error), after func(int)) *Job {
	j := &Job{ID: randToken()[:16], Action: action, Params: p, User: user, PlanID: planID, Started: s.now().UTC(), live: &liveBuf{}, fin: make(chan struct{})}
	s.jobs.add(j)
	s.jobWG.Add(1)
	go func() {
		defer s.jobWG.Done()
		defer close(j.fin)
		res, err := run(j.live)
		okRun := false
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
				okRun = env.Status == "ok" && !res.TimedOut
			}
		})
		if planID != "" {
			s.plans.ready(planID, okRun)
		}
		s.audit.log("job.done", user, "", action+" "+paramText(p)+" exit "+strconv.Itoa(exitOf(err, res)))
		if after != nil {
			after(exitOf(err, res))
		}
		if action == "check" {
			if jj, ok := s.jobs.get(j.ID); ok {
				s.saveLastCheck(&jj)
				s.feedCheck(&jj)
			}
		}
		if action == "validate" {
			if jj, ok := s.jobs.get(j.ID); ok {
				s.feedValidate(&jj)
			}
		}
	}()
	return j
}

func exitOf(err error, res *runner.Result) int {
	if err != nil || res == nil {
		return -1
	}
	return res.ExitCode
}

func paramText(p runner.Params) string {
	keys := make([]string, 0, len(p))
	for k := range p {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for i, k := range keys {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(k + "=" + p[k])
	}
	return b.String()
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
