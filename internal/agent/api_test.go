package agent

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/keans/nimbus/internal/unixsock"
	"github.com/keans/nimbus/internal/version"
)

func TestAPIRoles(t *testing.T) {
	a := &Agent{log: slog.New(slog.DiscardHandler)}
	do := func(role Role, method, path, body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		a.APIHandler(func(*http.Request) Role { return role }).ServeHTTP(w, httptest.NewRequest(method, path, strings.NewReader(body)))
		return w
	}
	w := do(RoleReader, "GET", PathVersion, "")
	var v VersionResponse
	if err := json.NewDecoder(w.Body).Decode(&v); err != nil || v.Version != version.Version ||
		v.Commit != version.Commit || v.BuildDate != version.BuildDate || v.Arch == "" ||
		v.API != APIVersion || v.Role != "reader" || v.Embedded {
		t.Fatalf("version: %d %+v %v", w.Code, v, err)
	}
	for _, c := range []struct {
		role         Role
		method, path string
	}{
		{RoleReader, "PUT", PathExitNode},
		{RoleOperator, "POST", PathShutdown},
		{RoleOperator, "POST", PathRotateKey},
		{RoleOperator, "GET", PathAdmin + "/nodes"},
	} {
		if w := do(c.role, c.method, c.path, `{"node":""}`); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "role") {
			t.Errorf("%v %s %s: %d %s", c.role, c.method, c.path, w.Code, w.Body)
		}
	}
	if w := do(RoleRoot, "GET", "/status", ""); w.Code != http.StatusNotFound {
		t.Errorf("unversioned path: %d", w.Code)
	}
	if w := do(RoleReader, "GET", PathStatus+"?since=x", ""); w.Code != http.StatusBadRequest {
		t.Errorf("bad since: %d", w.Code)
	}
}

func TestWaitRevision(t *testing.T) {
	a := &Agent{}
	start := time.Now()
	a.waitRevision(context.Background(), 0, 50*time.Millisecond)
	if time.Since(start) < 50*time.Millisecond {
		t.Fatal("returned before a change or the timeout")
	}
	go func() {
		time.Sleep(20 * time.Millisecond)
		a.notify()
	}()
	start = time.Now()
	a.waitRevision(context.Background(), 0, 5*time.Second)
	if time.Since(start) > 2*time.Second || a.revisionNow() != 1 {
		t.Fatalf("change not seen: %v, revision %d", time.Since(start), a.revisionNow())
	}
	start = time.Now()
	a.waitRevision(context.Background(), 0, 5*time.Second) // already past
	if time.Since(start) > 100*time.Millisecond {
		t.Fatal("waited although the revision was past since")
	}
}

// The group socket gives the operator role by the caller's groups: the
// test process is not root, and is in its own primary group.
func TestGroupRole(t *testing.T) {
	a := &Agent{log: slog.New(slog.DiscardHandler)}
	sock := filepath.Join(t.TempDir(), "s")
	var got Role
	stop, err := unixsock.Serve(sock, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = a.groupRole(r)
		w.Write([]byte("{}"))
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	call := func() Role {
		if err := unixsock.Call(context.Background(), sock, "GET", "/", nil, nil); err != nil {
			t.Fatal(err)
		}
		return got
	}
	if call() != RoleReader {
		t.Fatal("operator without an operator group")
	}
	a.cfg.OperatorGID = 999999
	if call() != RoleReader {
		t.Fatal("operator outside the operator group")
	}
	a.cfg.OperatorGID = primaryGID(t)
	if call() != RoleOperator {
		t.Fatal("no operator role in the operator group")
	}
}
