package service

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSystemdUnit(t *testing.T) {
	u, err := SystemdUnit(Spec{Exe: "/usr/local/bin/nimbus", Args: []string{"up", "--state-dir", "/var/lib/nimbus"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"ExecStart=/usr/local/bin/nimbus up --state-dir /var/lib/nimbus\n", "Restart=on-failure", "WantedBy=multi-user.target"} {
		if !strings.Contains(u, want) {
			t.Errorf("unit lacks %q:\n%s", want, u)
		}
	}
}

func TestLaunchdPlist(t *testing.T) {
	p, err := LaunchdPlist("x.nimbus", Spec{Exe: "/usr/local/bin/nimbus", Args: []string{"up"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"<string>x.nimbus</string>", "<string>/usr/local/bin/nimbus</string>\n\t\t<string>up</string>", "<key>SuccessfulExit</key>"} {
		if !strings.Contains(p, want) {
			t.Errorf("plist lacks %q:\n%s", want, p)
		}
	}
}

func TestSpecRejectsUnsafeArgs(t *testing.T) {
	for _, s := range []Spec{
		{Exe: "nimbus"},
		{Exe: "/opt/my apps/nimbus"},
		{Exe: "/usr/bin/nimbus", Args: []string{"--state-dir", "/var/lib/%h"}},
		{Exe: "/usr/bin/nimbus", Args: []string{"$HOME"}},
		{Exe: "/usr/bin/nimbus", Args: []string{"a\nExecStartPre=/bin/sh"}},
	} {
		if _, err := SystemdUnit(s); err == nil {
			t.Errorf("SystemdUnit(%+v) accepted", s)
		}
		if _, err := LaunchdPlist("l", s); err == nil {
			t.Errorf("LaunchdPlist(%+v) accepted", s)
		}
	}
}

func TestCheckExe(t *testing.T) {
	// A file in a temp dir is owned by the test user, not root.
	p := filepath.Join(t.TempDir(), "nimbus")
	if err := os.WriteFile(p, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() != 0 {
		if err := CheckExe(p); err == nil {
			t.Fatal("binary owned by a normal user accepted")
		}
	}
	// /bin/sh is root-owned on Linux and macOS.
	if err := CheckExe("/bin/sh"); err != nil {
		t.Fatalf("/bin/sh refused: %v", err)
	}
}

func TestServerUnit(t *testing.T) {
	s := Spec{Unit: Server, Exe: "/usr/local/bin/nimbus", Args: []string{"server", "run", "--config", "/etc/nimbus/server.yaml"}}
	u, err := SystemdUnit(s)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Description=Nimbus coordination server", "nimbus server uninstall",
		"ExecStart=/usr/local/bin/nimbus server run --config /etc/nimbus/server.yaml"} {
		if !strings.Contains(u, want) {
			t.Errorf("unit lacks %q:\n%s", want, u)
		}
	}
	p, err := LaunchdPlist("com.github.keans.nimbus-server", s)
	if err != nil || !strings.Contains(p, "/var/log/nimbus-server.log") || !strings.Contains(p, "nimbus server init") {
		t.Fatalf("plist: %v\n%s", err, p)
	}
	if a, _ := SystemdUnit(Spec{Exe: "/usr/local/bin/nimbus", Args: []string{"up"}}); !strings.Contains(a, "Nimbus mesh agent") {
		t.Errorf("agent unit by default:\n%s", a)
	}
}

// The server as its own user: no root rights but ports below 1024
// (ADR-0058).
func TestServerUnitAsUser(t *testing.T) {
	s := Spec{Unit: Server, Exe: "/usr/local/bin/nimbus", Args: []string{"server", "run"}, User: "nimbus"}
	u, err := SystemdUnit(s)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"User=nimbus\n", "Group=nimbus\n", "AmbientCapabilities=CAP_NET_BIND_SERVICE\n",
		"CapabilityBoundingSet=CAP_NET_BIND_SERVICE\n", "NoNewPrivileges=yes\n"} {
		if !strings.Contains(u, want) {
			t.Errorf("unit lacks %q:\n%s", want, u)
		}
	}
	for _, root := range []string{"", "root"} {
		s.User = root
		if u, _ := SystemdUnit(s); strings.Contains(u, "User=") || strings.Contains(u, "Capabilit") {
			t.Errorf("user %q:\n%s", root, u)
		}
	}
	for _, bad := range []string{"no body", "-x", "a$b", "Nimbus", strings.Repeat("a", 33)} {
		s.User = bad
		if _, err := SystemdUnit(s); err == nil {
			t.Errorf("user %q accepted", bad)
		}
	}
}

func TestPackageFiles(t *testing.T) {
	files, err := PackageFiles("/usr/bin/nimbus")
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 {
		t.Errorf("want only the agent's unit, got %d files", len(files))
	}
	for name, want := range map[string]string{
		"nimbus.service": "ExecStart=/usr/bin/nimbus up --state-dir /var/lib/nimbus\n",
	} {
		if !strings.Contains(files[name], want) || !strings.Contains(files[name], "Installed by 'the nimbus package'") {
			t.Errorf("%s:\n%s", name, files[name])
		}
	}
}
