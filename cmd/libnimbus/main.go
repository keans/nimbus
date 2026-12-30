//go:build darwin

// Command libnimbus is the nimbus core as a C library for the macOS and
// iOS apps' Network Extensions (ADR-0047), built with
// -buildmode=c-archive ('make apple-lib'). It is never part of the nimbus
// binary. The extension starts the agent on its tunnel's file descriptor,
// applies the settings the agent hands back, and passes the app's API
// requests through.
package main

/*
#include <stdlib.h>
#include "nimbus_callbacks.h"
*/
import "C"

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/url"
	"strings"
	"sync"
	"unsafe"

	"github.com/keans/nimbus/internal/agent"
	"github.com/keans/nimbus/internal/doctor"
	"github.com/keans/nimbus/internal/embed"
	"github.com/keans/nimbus/internal/netcfg"
	"github.com/keans/nimbus/internal/tlspin"
	"github.com/keans/nimbus/internal/version"
)

func main() {}

var (
	mu  sync.Mutex
	cur *embed.Tunnel
)

// lineWriter passes each log line to the extension.
type lineWriter struct {
	fn  C.nimbus_log_fn
	ctx unsafe.Pointer
}

func (w lineWriter) Write(p []byte) (int, error) {
	for _, line := range bytes.Split(bytes.TrimRight(p, "\n"), []byte("\n")) {
		cs := C.CString(string(line))
		C.nimbus_call_log(w.fn, w.ctx, cs)
		C.free(unsafe.Pointer(cs))
	}
	return len(p), nil
}

// nimbus_start starts the agent with options (JSON, see embed.Options) on
// the tunnel file descriptor fd, or with fd -1 on the utun this process
// owns. It returns NULL once the tunnel is up, or an error message to free
// with nimbus_free and its kind in *code: NIMBUS_START_NOT_JOINED without a
// join code or remembered server, else NIMBUS_START_FAILED (ADR-0048). ctx
// is passed back to the callbacks unchanged.
//
//export nimbus_start
func nimbus_start(options *C.char, fd C.int, settings C.nimbus_settings_fn, logfn C.nimbus_log_fn, ctx unsafe.Pointer, code *C.int) *C.char {
	msg, err := start(options, fd, settings, logfn, ctx)
	if err == nil {
		return nil
	}
	if code != nil {
		*code = C.NIMBUS_START_FAILED
		if errors.Is(err, embed.ErrNotJoined) {
			*code = C.NIMBUS_START_NOT_JOINED
		}
	}
	return C.CString(msg + err.Error())
}

// start starts the agent; on failure, msg prefixes err in the message.
func start(options *C.char, fd C.int, settings C.nimbus_settings_fn, logfn C.nimbus_log_fn, ctx unsafe.Pointer) (msg string, err error) {
	mu.Lock()
	defer mu.Unlock()
	if cur != nil {
		return "", errors.New("already running")
	}
	var opts embed.Options
	if err := json.Unmarshal([]byte(C.GoString(options)), &opts); err != nil {
		return "options: ", err
	}
	level := slog.LevelInfo
	if opts.Debug {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(lineWriter{logfn, ctx}, &slog.HandlerOptions{Level: level}))
	apply := func(s embed.Settings) error {
		b, err := json.Marshal(s)
		if err != nil {
			return err
		}
		cs := C.CString(string(b))
		defer C.free(unsafe.Pointer(cs))
		if C.nimbus_call_settings(settings, ctx, cs) != 0 {
			return errors.New("the system refused the network settings")
		}
		return nil
	}
	tunFD := int(fd)
	if tunFD < 0 {
		// The packet flow does not expose its file descriptor.
		var err error
		if tunFD, err = netcfg.FindTunnelFD(); err != nil {
			return "", err
		}
	}
	t, err := embed.Start(opts, tunFD, apply, log)
	if err != nil {
		return "", err
	}
	cur = t
	return "", nil
}

// nimbus_wait blocks until the agent stops and returns why (free it with
// nimbus_free), or NULL after nimbus_stop.
//
//export nimbus_wait
func nimbus_wait() *C.char {
	mu.Lock()
	t := cur
	mu.Unlock()
	if t == nil {
		return nil
	}
	if err := <-t.Done(); err != nil {
		mu.Lock()
		if cur == t {
			cur = nil
		}
		mu.Unlock()
		return C.CString(err.Error())
	}
	return nil
}

// nimbus_stop stops the agent and removes its settings.
//
//export nimbus_stop
func nimbus_stop() {
	mu.Lock()
	t := cur
	cur = nil
	mu.Unlock()
	if t != nil {
		t.Stop()
	}
}

// nimbus_api serves one API request (JSON, see embed.Request) and returns
// the response (embed.Response), to free with nimbus_free. It blocks as
// long as the request does: call it off the main thread.
//
//export nimbus_api
func nimbus_api(request *C.char) *C.char {
	mu.Lock()
	t := cur
	mu.Unlock()
	if t == nil {
		return C.CString(`{"status":503,"body":{"error":"the tunnel is not up"}}`)
	}
	return C.CString(string(t.API([]byte(C.GoString(request)))))
}

// doctorRequest is what nimbus_doctor checks: the server and its pins as a
// network's join code or settings name them, and the agent's status when
// the tunnel runs.
type doctorRequest struct {
	Server       string          `json:"server"`
	Fingerprints []string        `json:"fingerprints,omitempty"`
	Status       json.RawMessage `json:"status,omitempty"`
}

// doctorResponse answers a doctorRequest: the checks, or why none ran.
type doctorResponse struct {
	Checks []doctor.Check `json:"checks,omitempty"`
	Error  string         `json:"error,omitempty"`
}

// nimbus_doctor runs the checks of 'nimbus doctor' (ADR-0041, ADR-0054)
// for a request (JSON, doctorRequest) and returns a doctorResponse, to free
// with nimbus_free. It needs no running tunnel, so the app can call it
// when the tunnel does not start. It blocks for up to some 20 seconds:
// call it off the main thread.
//
//export nimbus_doctor
func nimbus_doctor(request *C.char) *C.char {
	b, _ := json.Marshal(runDoctor([]byte(C.GoString(request))))
	return C.CString(string(b))
}

func runDoctor(raw []byte) doctorResponse {
	var req doctorRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return doctorResponse{Error: "request: " + err.Error()}
	}
	if err := agent.CheckServerURL(req.Server, false); err != nil {
		return doctorResponse{Error: err.Error()}
	}
	u, err := url.Parse(req.Server)
	if err != nil {
		return doctorResponse{Error: err.Error()}
	}
	pins, err := tlspin.ParsePins(strings.Join(req.Fingerprints, ","))
	if err != nil {
		return doctorResponse{Error: err.Error()}
	}
	cfg := doctor.Config{Server: u, Pins: pins}
	if len(req.Status) > 0 {
		var s agent.Status
		if err := json.Unmarshal(req.Status, &s); err != nil {
			return doctorResponse{Error: "status: " + err.Error()}
		}
		cfg.Status = func(context.Context) (*agent.Status, error) { return &s, nil }
	}
	return doctorResponse{Checks: doctor.Run(context.Background(), cfg)}
}

// nimbus_version returns the core's version, to free with nimbus_free.
//
//export nimbus_version
func nimbus_version() *C.char { return C.CString(version.Version) }

// nimbus_free frees a string returned by this library.
//
//export nimbus_free
func nimbus_free(p *C.char) { C.free(unsafe.Pointer(p)) }
