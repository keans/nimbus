//go:build darwin && cgo

package main

import (
	"encoding/json"
	"net"
	"strings"
	"testing"
)

func TestRunDoctor(t *testing.T) {
	if r := runDoctor([]byte(`{`)); !strings.HasPrefix(r.Error, "request:") {
		t.Errorf("bad JSON: %+v", r)
	}
	if r := runDoctor([]byte(`{"server":"ftp://x"}`)); r.Error == "" {
		t.Errorf("bad URL accepted: %+v", r)
	}
	if r := runDoctor([]byte(`{"server":"https://x:1","fingerprints":["nope"]}`)); r.Error == "" {
		t.Errorf("bad pin accepted: %+v", r)
	}

	// Nothing listens: the TCP check fails, and the agent's status from
	// the request is checked.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	req, _ := json.Marshal(map[string]any{
		"server": "https://" + addr,
		"status": map[string]any{"hostname": "laptop", "last_error": "revoked", "peers": []any{}},
	})
	r := runDoctor(req)
	got := map[string]string{}
	for _, c := range r.Checks {
		got[c.Name] = c.Status
	}
	if r.Error != "" || got["server tcp"] != "FAIL" || got["agent"] != "FAIL" || got["peers"] != "warn" {
		t.Errorf("checks: %+v", r)
	}
	if _, ok := got["tun device"]; ok {
		t.Error("the app's check looked at the TUN device")
	}
}
