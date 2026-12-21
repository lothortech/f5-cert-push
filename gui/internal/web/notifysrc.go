package web

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/lothortech/f5-cert-push/gui/internal/notify"
)

// What the alert engine is told. These functions are pure: they turn what the tool reported into conditions.

func pair(dep, bigip string) string { return dep + "@" + bigip }

func shortText(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > n {
		s = strings.ToValidUTF8(s[:n], "") + "..."
	}
	return s
}

// checkConds turns the result of `--all --check` into conditions. env is nil when the tool gave no usable
// answer (why is in problem).
func checkConds(env *Envelope, problem string) []notify.Cond {
	tool := func(detail string) []notify.Cond {
		return []notify.Cond{{Key: "check:tool", Kind: notify.KindUnreachable, Severity: notify.High,
			Title:  "The check of the BIG-IPs could not be run",
			Detail: shortText(detail, 600),
			Hint:   "Open the configuration page and look at the problems it lists; make sure the tool and its configuration file are readable by the service account."}}
	}
	if env == nil || env.Schema != 1 {
		return tool(problem)
	}
	if env.ExitCode == 2 || (len(env.Results) == 0 && env.ExitCode != 0 && env.ExitCode != 4) {
		return tool(joinMax(env.Errors, 4) + " " + problem)
	}
	var out []notify.Cond
	for _, r := range env.Results {
		p := pair(r.Deployment, r.Bigip)
		switch r.Result {
		case "OUTDATED":
			out = append(out, notify.Cond{Key: "check:" + p + ":outdated", Kind: notify.KindOutdated, Severity: notify.Warn,
				Title:  fmt.Sprintf("%s is out of date on %s", r.Deployment, r.Bigip),
				Detail: "The BIG-IP does not serve the current certificate files. " + shortText(r.Message, 300),
				Hint:   "Open Deploy, run the dry run, then deploy " + r.Deployment + "."})
		case "NOT_SYNCED", "STANDBY":
			out = append(out, notify.Cond{Key: "check:" + p + ":sync", Kind: notify.KindSync, Severity: notify.Warn,
				Title:  fmt.Sprintf("%s is not In Sync (%s)", r.Bigip, r.Deployment),
				Detail: shortText(r.Message, 400),
				Hint:   "On the BIG-IP: tmsh show cm sync-status. Resolve the group before the next deployment."})
		case "FAILED", "FAILED_CHANGED", "CRITICAL", "LOCKED", "ROLLED_BACK":
			out = append(out, notify.Cond{Key: "check:" + p + ":unreachable", Kind: notify.KindUnreachable, Severity: notify.High,
				Title:  fmt.Sprintf("%s could not be checked on %s", r.Deployment, r.Bigip),
				Detail: shortText(r.Message, 400),
				Hint:   "Check that the BIG-IP is up and that the SSH key still works (SSH keys page, then Test)."})
		}
	}
	return out
}

// validateConds turns `--validate` into expiry conditions: a certificate close to expiry, or one that cannot be read.
func validateConds(env *Envelope, expiryDays int) []notify.Cond {
	if env == nil || env.Schema != 1 {
		return nil
	}
	var out []notify.Cond
	for _, c := range env.Certs {
		switch {
		case c.Status == "fail":
			out = append(out, notify.Cond{Key: "expiry:" + c.Name + ":unreadable", Kind: notify.KindExpiry, Severity: notify.High,
				Title:  fmt.Sprintf("Certificate %s cannot be read or is not valid", c.Name),
				Detail: "The certificate files for " + c.Name + " failed validation.",
				Hint:   "Run the validation from the Configuration page to see the reason."})
		case c.Status == "ok" && c.DaysLeft != nil && expiryDays > 0 && *c.DaysLeft <= expiryDays:
			d := *c.DaysLeft
			sev, when := notify.Warn, fmt.Sprintf("expires in %d days", d)
			switch {
			case d < 0:
				sev, when = notify.Critical, fmt.Sprintf("expired %d days ago", -d)
			case d <= 7:
				sev = notify.High
			}
			out = append(out, notify.Cond{Key: "expiry:" + c.Name, Kind: notify.KindExpiry, Severity: sev,
				Title:  fmt.Sprintf("Certificate %s is close to expiry", c.Name),
				Detail: fmt.Sprintf("%s %s (%s).", c.Name, when, shortText(c.NotAfter, 40)),
				Hint:   "Renew it (certbot or your CA), then deploy it. The alert clears when the files hold a newer certificate."})
		}
	}
	return out
}

// runConds reads the run records (newest first) and returns one condition for each deployment and BIG-IP
// whose most recent deploy or rollback did not end well. A later success clears it.
func runConds(recs []RunRecord, now time.Time) []notify.Cond {
	seen := map[string]bool{}
	var out []notify.Cond
	for _, rec := range recs {
		if rec.Mode != "deploy" && rec.Mode != "rollback" {
			continue
		}
		if t, err := time.Parse(time.RFC3339, rec.Started); err == nil && now.Sub(t) > 14*24*time.Hour {
			continue
		}
		for _, r := range rec.Results {
			p := pair(r.Deployment, r.Bigip)
			if seen[p] {
				continue
			}
			var sev, hint string
			switch r.Result {
			case "UPDATED", "UPTODATE", "IN_SYNC":
				seen[p] = true
				continue
			case "CRITICAL":
				sev = notify.Critical
				hint = "A BIG-IP may be in an unknown state and the lock was left in place on purpose. Inspect it by hand before running anything else (the message above says what failed)."
			case "FAILED_CHANGED":
				sev = notify.High
				hint = "Some objects were changed before the failure. Open Backups for this deployment and roll back to the set from before this run."
			case "ROLLED_BACK":
				sev = notify.High
				hint = "The previous certificate was restored. Fix the cause, run the dry run again, then deploy."
			case "FAILED":
				sev = notify.High
				hint = "Nothing was changed on the BIG-IP. Read the message, fix the cause, run the dry run, then deploy."
			case "LOCKED":
				sev = notify.Warn
				hint = "Another run holds the lock for that BIG-IP. If no run is going, see the lock section of the operations guide."
			default:
				continue
			}
			seen[p] = true
			out = append(out, notify.Cond{Key: "run:" + p, Kind: notify.KindDeploy, Severity: sev,
				Title:  fmt.Sprintf("%s: %s on %s", r.Deployment, strings.ToLower(strings.ReplaceAll(r.Result, "_", " ")), r.Bigip),
				Detail: fmt.Sprintf("%s (%s, exit code %d, started %s by %s). %s", rec.Mode, rec.Trigger, r.ExitCode, rec.Started, rec.User, shortText(r.Message, 400)),
				Hint:   hint})
		}
	}
	return out
}

// readRuns reads up to n of the newest run records, and counts the files the service account cannot read (a run
// by root writes them 0600).
func readRuns(dir string, n int) (recs []RunRecord, unreadable int) {
	ents, err := os.ReadDir(filepath.Join(dir, "_runs"))
	if err != nil {
		if os.IsPermission(err) {
			unreadable = 1
		}
		return nil, unreadable
	}
	var names []string
	for _, e := range ents {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
			names = append(names, e.Name())
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(names)))
	if len(names) > n {
		names = names[:n]
	}
	for _, nm := range names {
		b, err := os.ReadFile(filepath.Join(dir, "_runs", nm))
		if err != nil {
			unreadable++
			continue
		}
		var r RunRecord
		if json.Unmarshal(b, &r) == nil && r.Schema == 1 {
			recs = append(recs, r)
		}
	}
	return recs, unreadable
}

// ---- the background work ---------------------------------------------------

type bgState struct {
	mu         sync.Mutex
	unreadable int
	lastScan   time.Time
	lastCheck  time.Time
}

func (b *bgState) get() (int, time.Time, time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.unreadable, b.lastScan, b.lastCheck
}

// feedCheck is called when a check finished, whoever started it.
func (s *Server) feedCheck(j *Job) {
	problem := j.Err
	if problem == "" && j.TimedOut {
		problem = "the check ran out of time"
	}
	if problem == "" && j.Env == nil {
		problem = "the tool gave no usable answer (exit code " + fmt.Sprint(j.ExitCode) + "): " + shortText(j.Stderr, 300)
	}
	s.Notify.Update("check", checkConds(j.Env, problem))
	s.bg.mu.Lock()
	s.bg.lastCheck = s.now()
	s.bg.mu.Unlock()
}

func (s *Server) feedValidate(j *Job) {
	if j.Env == nil || j.TimedOut {
		return
	}
	s.Notify.Update("expiry", validateConds(j.Env, s.Notify.Config().ExpiryDays))
}

// scanRuns reads the run records and updates the deployment alerts.
func (s *Server) scanRuns(ctx context.Context) {
	res, err := s.Runner.Run(ctx, "list", nil, nil)
	if err != nil {
		return
	}
	var env Envelope
	if jsonUnmarshal(res.Stdout, &env) != nil || env.Schema != 1 || env.BackupDir == "" {
		return
	}
	recs, bad := readRuns(env.BackupDir, 300)
	s.bg.mu.Lock()
	s.bg.unreadable, s.bg.lastScan = bad, s.now()
	s.bg.mu.Unlock()
	if len(recs) == 0 && bad > 0 {
		return // nothing could be read: do not take that as "everything is fine" and resolve the alerts
	}
	s.Notify.Update("runs", runConds(recs, s.now().UTC()))
}

// StartBackground starts the run-record scan and the scheduled check. It stops when ctx ends.
func (s *Server) StartBackground(ctx context.Context) {
	s.bgWG.Add(1)
	go func() {
		defer s.bgWG.Done()
		s.scanRuns(ctx)
		scan := time.NewTicker(2 * time.Minute)
		defer scan.Stop()
		next := s.nextCheck()
		for {
			wait := time.Until(next)
			if wait < 0 {
				wait = 0
			}
			t := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-scan.C:
				t.Stop()
				s.scanRuns(ctx)
			case <-t.C:
				if every := s.Notify.Config().CheckEvery(); every > 0 {
					if s.runScheduled(ctx) {
						next = s.now().Add(every)
					} else {
						next = s.now().Add(5 * time.Minute) // busy: try again soon
					}
				} else {
					next = s.now().Add(10 * time.Minute) // off: look at the setting again later
				}
			}
		}
	}()
}

// nextCheck is when the scheduled check is next due: every interval after the last finished check, so a restart
// neither skips a check nor runs two close together.
func (s *Server) nextCheck() time.Time {
	every := s.Notify.Config().CheckEvery()
	if every <= 0 {
		return s.now().Add(10 * time.Minute)
	}
	if j := s.loadLastCheck(); j != nil && !j.Finished.IsZero() {
		if n := j.Finished.Add(every); n.After(s.now()) {
			return n
		}
	}
	return s.now().Add(time.Minute) // never run, or overdue: soon after start
}

// runScheduled runs the check and the certificate validation as the "scheduler" user; false means a run of
// that kind was already going.
func (s *Server) runScheduled(ctx context.Context) bool {
	// a new installation has nothing to check yet: that is not a problem to raise
	if env, err := s.loadList(ctx); err == nil && !env.anyEnabled() {
		s.Notify.Update("check", nil)
		return true
	}
	j, err := s.startJob("scheduler", "check", nil, "")
	if err != nil {
		return false
	}
	s.waitJob(ctx, j.ID)
	if v, err := s.startJob("scheduler", "validate", nil, ""); err == nil {
		s.waitJob(ctx, v.ID)
	}
	return true
}

func (s *Server) waitJob(ctx context.Context, id string) {
	j, ok := s.jobs.get(id)
	if !ok {
		return
	}
	select {
	case <-j.fin:
	case <-ctx.Done():
	}
}
