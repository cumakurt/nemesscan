package scan

import (
	"encoding/json"
	"os"
	"sync"
	"time"
)

var auditMu sync.Mutex

type auditRecord struct {
	Time     string `json:"time"`
	Target   string `json:"target"`
	CVE      string `json:"cve"`
	Action   string `json:"action"`
	Status   string `json:"status"`
	Detail   string `json:"detail,omitempty"`
	Evidence any    `json:"evidence,omitempty"`
}

func writeAudit(path string, rec auditRecord) {
	if path == "" {
		return
	}
	rec.Time = time.Now().UTC().Format(time.RFC3339)
	b, err := json.Marshal(rec)
	if err != nil {
		return
	}
	auditMu.Lock()
	defer auditMu.Unlock()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(append(b, '\n'))
}
