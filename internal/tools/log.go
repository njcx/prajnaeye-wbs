package tools

import (
	"encoding/json"
	"os"
	"sync"
	"time"
)

// CallRecord is one tool invocation in the execution log.
type CallRecord struct {
	Seq         int             `json:"seq"`
	Tool        string          `json:"tool"`
	Group       string          `json:"group,omitempty"`
	Args        json.RawMessage `json:"args,omitempty"`
	Status      string          `json:"status"` // ok | error
	ErrorCode   string          `json:"error_code,omitempty"`
	Error       string          `json:"error,omitempty"`
	DurationMS  int64           `json:"duration_ms"`
	CacheHit    bool            `json:"cache_hit,omitempty"`
	ResultBytes int             `json:"result_bytes,omitempty"`
	ResultBrief string          `json:"result_brief,omitempty"`
	StartedAt   time.Time       `json:"started_at"`
}

// CallLog keeps an ordered, concurrency-safe record of tool executions and
// optionally appends each record as JSONL to a file.
type CallLog struct {
	mu      sync.Mutex
	seq     int
	records []CallRecord
	file    *os.File
}

// NewCallLog creates a log. When path is non-empty, records are appended as
// JSON lines to that file.
func NewCallLog(path string) (*CallLog, error) {
	l := &CallLog{}
	if path != "" {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			return nil, err
		}
		l.file = f
	}
	return l, nil
}

// begin registers the start of a call.
func (l *CallLog) begin(tool, group string, args json.RawMessage) CallRecord {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.seq++
	rec := CallRecord{Seq: l.seq, Tool: tool, Group: group, StartedAt: time.Now()}
	if len(args) > 0 {
		a := append([]byte(nil), args...)
		if len(a) > 2000 {
			a = append(a[:2000], []byte("...(truncated)")...)
		}
		rec.Args = a
	}
	return rec
}

// finish stores a completed record.
func (l *CallLog) finish(rec CallRecord, err error, resultBytes int, brief string) CallRecord {
	rec.DurationMS = time.Since(rec.StartedAt).Milliseconds()
	rec.ResultBytes = resultBytes
	rec.ResultBrief = brief
	if err != nil {
		rec.Status = "error"
		te := AsToolError(err)
		rec.ErrorCode = te.Code
		rec.Error = te.Message
	} else {
		rec.Status = "ok"
	}
	l.mu.Lock()
	l.records = append(l.records, rec)
	if l.file != nil {
		if data, merr := json.Marshal(rec); merr == nil {
			_, _ = l.file.Write(append(data, '\n'))
		}
	}
	l.mu.Unlock()
	return rec
}

// Records returns a copy of all records.
func (l *CallLog) Records() []CallRecord {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]CallRecord, len(l.records))
	copy(out, l.records)
	return out
}

// Summary counts calls and errors.
func (l *CallLog) Summary() (calls, errors int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, r := range l.records {
		calls++
		if r.Status != "ok" {
			errors++
		}
	}
	return calls, errors
}

// Close closes the JSONL file if open.
func (l *CallLog) Close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file != nil {
		_ = l.file.Close()
		l.file = nil
	}
}
