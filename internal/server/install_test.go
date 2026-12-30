package server

import (
	"crypto/tls"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/keans/nimbus/internal/proto"
)

// installServer serves the install script over the self-signed TLS that
// join codes pin, with bin as the download for this platform.
func installServer(t *testing.T, bin string) (*Server, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	url := "https://" + ln.Addr().String()
	s, _, _ := newTestServer(t, func(c *Config) {
		c.PublicURL, c.SelfSignedTLS = url, true
		c.Downloads = map[string]string{runtime.GOOS + "-" + runtime.GOARCH: bin, "linux-riscv": bin}
	})
	hs := &http.Server{Handler: s.Handler()}
	go hs.Serve(tls.NewListener(ln, s.TLSConfig()))
	t.Cleanup(func() { hs.Close() })
	return s, url
}

func TestInstallCommand(t *testing.T) {
	s, url := installServer(t, "/bin/sh")
	one := s.InstallCommand("nj1-abc", false)
	if !strings.HasPrefix(one, "curl -fsS -k --pinnedpubkey sha256//") ||
		!strings.HasSuffix(one, " '"+url+"/install.sh' | sudo sh -s -- --join=nj1-abc") {
		t.Fatalf("single-use: %s", one)
	}
	if many := s.InstallCommand("nj1-abc", true); strings.Contains(many, "nj1-abc") || !strings.HasSuffix(many, "| sudo sh") {
		t.Fatalf("a reusable key's code must not be on the command line: %s", many)
	}
	// The created key carries it; without downloads there is none.
	var resp proto.AdminCreateAuthKeyResponse
	adminDo(t, s.AdminHandler(), "POST", proto.AdminPathAuthKeys, proto.AdminCreateAuthKeyRequest{}, &resp)
	if !strings.Contains(resp.InstallCommand, "--join="+resp.JoinCode) {
		t.Fatalf("created key: %+v", resp)
	}
	s.cfg.Downloads = nil
	if s.InstallCommand("nj1-abc", false) != "" {
		t.Fatal("install command without downloads")
	}
}

// The script, run for real: it checks the pin and the checksum, installs
// the binary and runs it with the join code in a file.
func TestInstallScript(t *testing.T) {
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("no curl")
	}
	dir := t.TempDir()
	fake := filepath.Join(dir, "fake-nimbus")
	// Records its arguments and the join code it was given.
	os.WriteFile(fake, []byte("#!/bin/sh\necho \"$@\" > \"$(dirname \"$0\")/args\"\ncat \"$3\" > \"$(dirname \"$0\")/code\"\n"), 0o755)
	s, url := installServer(t, fake)
	run := func(curlPin string, args ...string) (string, error) {
		binDir := filepath.Join(dir, "bin")
		os.RemoveAll(binDir)
		line := "curl -fsS -k --pinnedpubkey " + curlPin + " " + url + "/install.sh | sh -s -- --bin-dir=" + binDir + " --no-service " + strings.Join(args, " ")
		out, err := exec.Command("sh", "-c", line).CombinedOutput()
		return string(out), err
	}
	out, err := run(s.pinOption(), "--join=nj1-code", "--hostname=web1")
	if err != nil {
		t.Fatalf("install: %v\n%s", err, out)
	}
	args, _ := os.ReadFile(filepath.Join(dir, "bin", "args"))
	code, _ := os.ReadFile(filepath.Join(dir, "bin", "code"))
	if !strings.HasPrefix(string(args), "up --join-file ") || !strings.HasSuffix(strings.TrimSpace(string(args)), " --hostname=web1") ||
		strings.TrimSpace(string(code)) != "nj1-code" {
		t.Fatalf("binary ran with %q, code %q\n%s", args, code, out)
	}
	if fi, err := os.Stat(filepath.Join(dir, "bin", "nimbus")); err != nil || fi.Mode().Perm() != 0o755 {
		t.Fatalf("installed binary: %v %v", fi, err)
	}

	// A wrong pin: curl refuses the server, so sh gets no script and
	// nothing is installed (the pipe's status is sh's).
	if out, _ := run("sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "--join=x"); !strings.Contains(out, "pinned public key") {
		t.Fatalf("wrong pin:\n%s", out)
	}
	if _, err := os.Stat(filepath.Join(dir, "bin", "nimbus")); err == nil {
		t.Fatal("installed through a wrong pin")
	}
	// A binary that changed after the script was served fails the check.
	if out, err := exec.Command("sh", "-c", "curl -fsS -k "+url+"/install.sh").Output(); err != nil {
		t.Fatal(err)
	} else {
		os.WriteFile(filepath.Join(dir, "install.sh"), out, 0o600)
	}
	os.WriteFile(fake, []byte("#!/bin/sh\necho tampered\n"), 0o755)
	out2, err := exec.Command("sh", filepath.Join(dir, "install.sh"), "--bin-dir="+filepath.Join(dir, "bin2"), "--no-service", "--join=x").CombinedOutput()
	if err == nil || !strings.Contains(string(out2), "checksum mismatch") {
		t.Fatalf("tampered binary: %v\n%s", err, out2)
	}
	if _, err := os.Stat(filepath.Join(dir, "bin2", "nimbus")); err == nil {
		t.Fatal("tampered binary installed")
	}
}
