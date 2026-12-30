// Package audit appends administrator actions to a log of their own, one
// JSON object per line (ADR-0051), apart from the operational log.
package audit

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

// Results of an action.
const (
	ResultOK     = "ok"     // done
	ResultError  = "error"  // tried and failed, see Entry.Error
	ResultDenied = "denied" // refused: the actor may not do it
)

// Kinds of actor.
const (
	ActorSocket = "socket" // the server's local admin socket (ADR-0014)
	ActorNode   = "node"   // an admin node through its agent (ADR-0037)
	ActorCLI    = "cli"    // a command on the server host working on the database file
	ActorServer = "server" // the server itself, such as removing stale nodes (ADR-0057)
)

// Actor says who acted.
type Actor struct {
	Type     string `json:"type"`
	NodeID   string `json:"node_id,omitempty"`
	Hostname string `json:"hostname,omitempty"`
	Client   string `json:"client,omitempty"` // the address an admin node connected from
	UID      *int   `json:"uid,omitempty"`
	SudoUser string `json:"sudo_user,omitempty"`
}

// Local is the actor for a command run on this host: its user, and the
// user who ran sudo.
func Local() Actor {
	uid := os.Getuid()
	return Actor{Type: ActorCLI, UID: &uid, SudoUser: os.Getenv("SUDO_USER")}
}

// Entry is one line of the audit log.
type Entry struct {
	Time    time.Time      `json:"time"`
	Actor   Actor          `json:"actor"`
	Action  string         `json:"action"`
	Target  string         `json:"target,omitempty"`
	Details map[string]any `json:"details,omitempty"`
	Result  string         `json:"result"`
	Error   string         `json:"error,omitempty"`
}

// Log appends entries to a file. A nil *Log records nothing.
type Log struct {
	path string
	mu   sync.Mutex
}

// Open checks that the file at path can be appended to, creating it with
// mode 0600, and returns the log. The file is opened again for every
// entry, so a log rotation needs no signal.
func Open(path string) (*Log, error) {
	l := &Log{path: path}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("audit log: %w", err)
	}
	f, err := l.open()
	if err != nil {
		return nil, err
	}
	return l, f.Close()
}

func (l *Log) open() (*os.File, error) {
	_, statErr := os.Lstat(l.path)
	f, err := os.OpenFile(l.path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return nil, fmt.Errorf("audit log: %w", err)
	}
	if errors.Is(statErr, fs.ErrNotExist) {
		ownLikeDir(f, filepath.Dir(l.path))
	}
	if st, err := f.Stat(); err == nil && st.Mode().Perm()&0o077 != 0 {
		f.Close()
		return nil, fmt.Errorf("audit log %s: mode %v, want 0600: others must not read or change it", l.path, st.Mode().Perm())
	}
	return f, nil
}

// Path is the file the log appends to.
func (l *Log) Path() string { return l.path }

// Write appends e, with the current time if it has none, and syncs the
// file so that the entry survives a crash.
func (l *Log) Write(e Entry) error {
	if l == nil {
		return nil
	}
	if e.Time.IsZero() {
		e.Time = time.Now()
	}
	e.Time = e.Time.UTC()
	b, err := json.Marshal(e)
	if err != nil {
		return fmt.Errorf("audit log: %w", err)
	}
	b = append(b, '\n')
	l.mu.Lock()
	defer l.mu.Unlock()
	f, err := l.open()
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return fmt.Errorf("audit log: %w", err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return fmt.Errorf("audit log: %w", err)
	}
	return f.Close()
}

// Result is ResultOK for a nil error, else ResultError.
func Result(err error) (result, msg string) {
	if err == nil {
		return ResultOK, ""
	}
	return ResultError, err.Error()
}

// DefaultPath is the audit log next to the server database db.
func DefaultPath(db string) string { return filepath.Join(filepath.Dir(db), "audit.log") }

// Off turns the audit log off as the value of --audit-log.
const Off = "off"

// Resolve maps an --audit-log value to a path: "" is the file next to db,
// Off is none ("").
func Resolve(flag, db string) string {
	switch flag {
	case Off:
		return ""
	case "":
		return DefaultPath(db)
	}
	return flag
}

// ownLikeDir gives a file root just created to the owner of its directory:
// a command run as root on the server host must not create a log that a
// server running as its own user cannot append to (ADR-0058).
func ownLikeDir(f *os.File, dir string) {
	if os.Geteuid() != 0 {
		return
	}
	if fi, err := os.Stat(dir); err == nil {
		if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid != 0 {
			_ = f.Chown(int(st.Uid), int(st.Gid))
		}
	}
}
