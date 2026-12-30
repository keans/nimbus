package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"runtime"
	"slices"
	"strconv"
	"time"

	"github.com/keans/nimbus/internal/netcfg"
	"github.com/keans/nimbus/internal/proto"
	"github.com/keans/nimbus/internal/unixsock"
	"github.com/keans/nimbus/internal/version"
)

// The agent's local API (ADR-0046): what 'nimbus' and user interfaces
// use, on Linux and macOS over unix sockets, and in the Apple apps through
// the Network Extension's provider messages (ADR-0047). JSON over HTTP,
// versioned by path prefix.
const (
	APIVersion = 1
	APIPrefix  = "/v1"

	PathVersion   = APIPrefix + "/version"
	PathStatus    = APIPrefix + "/status"
	PathExitNode  = APIPrefix + "/exit-node"
	PathRotateKey = APIPrefix + "/rotate-key"
	PathShutdown  = APIPrefix + "/shutdown"
	// PathAdmin forwards admin requests to the server with the node
	// token (ADR-0037).
	PathAdmin = APIPrefix + "/admin"
)

// Role is what a caller of the API may do.
type Role int

const (
	// RoleReader reads the status: members of --status-group.
	RoleReader Role = iota
	// RoleOperator also chooses the exit node: members of
	// --operator-group.
	RoleOperator
	// RoleRoot may do everything: root on its own socket, and the app
	// that owns a Network Extension.
	RoleRoot
)

// VersionResponse is the body of GET PathVersion.
type VersionResponse struct {
	Version    string `json:"version"`
	Commit     string `json:"commit"`
	BuildDate  string `json:"build_date"`
	Arch       string `json:"arch"`
	API        int    `json:"api"`
	OS         string `json:"os"`
	Role       string `json:"role"`
	Embedded   bool   `json:"embedded,omitempty"` // running in a Network Extension
	CanForward bool   `json:"can_forward"`        // can be an exit node or subnet router
}

var roleNames = map[Role]string{RoleReader: "reader", RoleOperator: "operator", RoleRoot: "root"}

// maxWait caps how long GET PathStatus?since= waits.
const maxWait = 60 * time.Second

// APIHandler serves the local API; role tells what each caller may do.
func (a *Agent) APIHandler(role func(*http.Request) Role) http.Handler {
	mux := http.NewServeMux()
	need := func(min Role, h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if role(r) < min {
				writeAPIErr(w, http.StatusForbidden, "this needs the "+roleNames[min]+" role (see 'nimbus up --operator-group')")
				return
			}
			h(w, r)
		}
	}
	mux.HandleFunc("GET "+PathVersion, func(w http.ResponseWriter, r *http.Request) {
		writeAPIJSON(w, http.StatusOK, VersionResponse{
			Version: version.Version, Commit: version.Commit, BuildDate: version.BuildDate, Arch: runtime.GOARCH,
			API: APIVersion, OS: runtime.GOOS,
			Role: roleNames[role(r)], Embedded: a.cfg.Host != nil, CanForward: a.host().CanForward()})
	})
	mux.HandleFunc("GET "+PathStatus, func(w http.ResponseWriter, r *http.Request) {
		if since := r.URL.Query().Get("since"); since != "" {
			n, err := strconv.ParseUint(since, 10, 64)
			if err != nil {
				writeAPIErr(w, http.StatusBadRequest, "since must be a revision number")
				return
			}
			wait := 25 * time.Second
			if s := r.URL.Query().Get("wait"); s != "" {
				if wait, err = time.ParseDuration(s); err != nil || wait < 0 {
					writeAPIErr(w, http.StatusBadRequest, "wait must be a duration such as 25s")
					return
				}
			}
			a.waitRevision(r.Context(), n, min(wait, maxWait))
		}
		s, err := a.status()
		if err != nil {
			writeAPIErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeAPIJSON(w, http.StatusOK, s)
	})
	mux.HandleFunc("PUT "+PathExitNode, need(RoleOperator, func(w http.ResponseWriter, r *http.Request) {
		var req ExitRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<10)).Decode(&req); err != nil {
			writeAPIErr(w, http.StatusBadRequest, "invalid JSON")
			return
		}
		resp, err := a.setExitNode(r.Context(), req.Node)
		if err != nil {
			code := http.StatusInternalServerError
			if errors.Is(err, errNoExit) {
				code = http.StatusBadRequest
			}
			writeAPIErr(w, code, err.Error())
			return
		}
		writeAPIJSON(w, http.StatusOK, resp)
	}))
	mux.HandleFunc("POST "+PathRotateKey, need(RoleRoot, func(w http.ResponseWriter, r *http.Request) {
		k, err := a.RotateKey(r.Context())
		if err != nil {
			writeAPIErr(w, http.StatusBadGateway, err.Error())
			return
		}
		writeAPIJSON(w, http.StatusOK, RotateKeyResponse{PublicKey: k.String()})
	}))
	mux.HandleFunc("POST "+PathShutdown, need(RoleRoot, func(w http.ResponseWriter, _ *http.Request) {
		a.log.Info("shutdown requested through the API")
		w.WriteHeader(http.StatusAccepted)
		a.shutdown()
	}))
	mux.HandleFunc(PathAdmin+"/", need(RoleRoot, a.adminProxy))
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		writeAPIErr(w, http.StatusNotFound, "no such endpoint in API v1")
	})
	return mux
}

func writeAPIJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func writeAPIErr(w http.ResponseWriter, code int, msg string) {
	writeAPIJSON(w, code, proto.Error{Error: msg})
}

// serveStatus serves the whole API on a socket only root can connect to.
func (a *Agent) serveStatus(path string) (stop func(), err error) {
	return unixsock.Serve(path, a.APIHandler(func(*http.Request) Role { return RoleRoot }))
}

// serveGroupStatus serves the API to the members of the group gid
// (ADR-0022): reading for all of them, operating for members of the
// operator group (ADR-0046), which the caller's credentials tell.
func (a *Agent) serveGroupStatus(path string, gid int) (stop func(), err error) {
	return unixsock.ServeGroup(path, a.APIHandler(a.groupRole), gid)
}

func (a *Agent) groupRole(r *http.Request) Role {
	if a.cfg.OperatorGID <= 0 {
		return RoleReader
	}
	c := unixsock.Conn(r.Context())
	if c == nil {
		return RoleReader
	}
	uid, gids, err := netcfg.PeerCred(c)
	if err != nil {
		a.log.Debug("caller's credentials", "err", err)
		return RoleReader
	}
	if uid == 0 || slices.Contains(gids, uint32(a.cfg.OperatorGID)) {
		return RoleOperator
	}
	return RoleReader
}

// notify marks a change of the state that GET PathStatus reports.
func (a *Agent) notify() {
	a.revMu.Lock()
	defer a.revMu.Unlock()
	a.rev++
	if a.revCh != nil {
		close(a.revCh)
	}
	a.revCh = make(chan struct{})
}

func (a *Agent) revisionNow() uint64 {
	a.revMu.Lock()
	defer a.revMu.Unlock()
	return a.rev
}

// waitRevision returns when the revision is past since, after wait, or
// when ctx ends.
func (a *Agent) waitRevision(ctx context.Context, since uint64, wait time.Duration) {
	t := time.NewTimer(wait)
	defer t.Stop()
	for {
		a.revMu.Lock()
		if a.revCh == nil {
			a.revCh = make(chan struct{})
		}
		rev, ch := a.rev, a.revCh
		a.revMu.Unlock()
		if rev > since {
			return
		}
		select {
		case <-ch:
		case <-t.C:
			return
		case <-ctx.Done():
			return
		}
	}
}
