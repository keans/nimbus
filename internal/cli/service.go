package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/keans/nimbus/internal/agent"
	"github.com/keans/nimbus/internal/service"
)

// ServiceCmd manages the agent as a system service (ADR-0021).
type ServiceCmd struct {
	Install   ServiceInstallCmd   `cmd:"" help:"Join (if needed), remember the settings and start the agent now and at every boot."`
	Uninstall ServiceUninstallCmd `cmd:"" help:"Stop the agent service and remove it. The node stays registered."`
}

// ServiceInstallCmd installs and starts the service.
type ServiceInstallCmd struct {
	nodeFlags `embed:""`
}

// Run registers the node, so that a bad join code fails here rather than in
// the background, then installs the service.
func (c *ServiceInstallCmd) Run(g *Globals) error {
	if err := needRoot(); err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		return err
	}
	if err := service.CheckExe(exe); err != nil {
		return err
	}
	stateDir, err := filepath.Abs(c.StateDir)
	if err != nil {
		return err
	}
	c.StateDir = stateDir
	cfg, err := c.config(g.Logger())
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	reg, err := agent.Join(ctx, cfg)
	if err != nil {
		return err
	}
	if err := service.Install(service.Spec{Exe: exe, Args: []string{"up", "--state-dir", stateDir}}); err != nil {
		return &joinedError{err}
	}
	fmt.Printf("Joined as %s (%s). The agent runs as a service now and starts at boot.\nCheck it with 'sudo nimbus status'.\n",
		safe(reg.Hostname), reg.OverlayIP)
	return nil
}

// joinedError: the node joined, and is registered with its state saved,
// but the service did not install. Running 'service install' again needs
// no join code.
type joinedError struct{ err error }

func (e *joinedError) Error() string {
	return "joined, but the service did not install: " + e.err.Error()
}

func (e *joinedError) Unwrap() error { return e.err }

// ServiceUninstallCmd removes the service.
type ServiceUninstallCmd struct{}

// Run stops and removes the service.
func (c *ServiceUninstallCmd) Run(*Globals) error {
	if err := needRoot(); err != nil {
		return err
	}
	if err := service.Uninstall(service.Agent); err != nil {
		return err
	}
	fmt.Println("Service removed. The node is still registered; run 'nimbus nodes remove' on the server to remove it.")
	return nil
}

// DownCmd stops a running agent.
type DownCmd struct {
	StateDir string        `default:"${state_dir}" env:"NIMBUS_STATE_DIR" type:"path" help:"State directory of the agent."`
	Timeout  time.Duration `default:"15s" env:"NIMBUS_DOWN_TIMEOUT" help:"How long to wait for the agent to exit."`
}

// Run asks the agent to exit over its status socket and waits until the
// socket is gone.
func (c *DownCmd) Run(*Globals) error {
	socket := filepath.Join(c.StateDir, agent.SocketName)
	ctx, cancel := context.WithTimeout(context.Background(), c.Timeout)
	defer cancel()
	if err := agent.Shutdown(ctx, socket); err != nil {
		return noAgentErr(err)
	}
	for {
		if _, err := os.Stat(socket); errors.Is(err, os.ErrNotExist) {
			break
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("the agent did not exit within %s", c.Timeout)
		case <-time.After(100 * time.Millisecond):
		}
	}
	fmt.Printf("nimbus is down. Start it again with 'sudo nimbus up' (or, if installed as a service, '%s').\n", service.StartHint(service.Agent))
	return nil
}

func needRoot() error {
	if os.Geteuid() != 0 {
		return errors.New("this command needs root; run it with sudo")
	}
	return nil
}
