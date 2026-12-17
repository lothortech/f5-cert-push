package web

import (
	"encoding/json"
	"os"
	"sync"
	"time"
)

// auditLog appends one JSON line per event to a file only the service account can read.
type auditLog struct {
	mu sync.Mutex
	f  *os.File
}

func openAudit(path string) (*auditLog, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	return &auditLog{f: f}, nil
}

type auditEvent struct {
	Time   string `json:"time"`
	Event  string `json:"event"`
	User   string `json:"user,omitempty"`
	Addr   string `json:"addr,omitempty"`
	Detail string `json:"detail,omitempty"`
}

func (a *auditLog) log(event, user, addr, detail string) {
	if a == nil {
		return
	}
	b, _ := json.Marshal(auditEvent{Time: time.Now().UTC().Format(time.RFC3339), Event: event, User: user, Addr: addr, Detail: detail})
	a.mu.Lock()
	defer a.mu.Unlock()
	a.f.Write(append(b, '\n'))
}

func (a *auditLog) close() {
	if a != nil {
		a.f.Close()
	}
}
