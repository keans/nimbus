package cli

import (
	"strings"
	"testing"

	"github.com/alecthomas/kong"
)

// sharedEnv are the variables that flags of different wording share,
// because they mean the same thing for each command (ADR-0076).
var sharedEnv = map[string]bool{
	"NIMBUS_ADMIN_SOCKET": true, "NIMBUS_AUDIT_LOG": true, "NIMBUS_DB": true, "NIMBUS_JSON": true,
	"NIMBUS_JOIN": true, "NIMBUS_JOIN_FILE": true, "NIMBUS_SERVER": true, "NIMBUS_SERVER_FINGERPRINT": true,
	"NIMBUS_INSECURE_HTTP": true, "NIMBUS_STATE_DIR": true, "NIMBUS_STATUS_SOCKET": true,
}

// crossEnv are the variables that server and agent commands share: the
// output format, and the agent's state directory, through which the admin
// commands reach the server from an admin node.
var crossEnv = map[string]bool{"NIMBUS_JSON": true, "NIMBUS_STATE_DIR": true}

// A NIMBUS_* variable set for one command must not change another in a
// way nobody meant: it is shared only by flags with the same help, or as
// listed in sharedEnv, and not between server and agent commands, so that
// one host can run both, except as listed in crossEnv (ADR-0076).
func TestEnvVarsNotShared(t *testing.T) {
	var c CLI
	k, err := kong.New(&c, Vars())
	if err != nil {
		t.Fatal(err)
	}
	type use struct{ path, section, help string }
	uses := map[string][]use{}
	for _, top := range k.Model.Children {
		sec := top.Tag.Get("config")
		var walk func(n *kong.Node)
		walk = func(n *kong.Node) {
			for _, f := range n.Flags {
				for _, e := range f.Envs {
					if !strings.HasPrefix(e, "NIMBUS_") {
						t.Errorf("%s --%s: variable %s, want NIMBUS_*", n.Path(), f.Name, e)
					}
					uses[e] = append(uses[e], use{n.Path() + " --" + f.Name, sec, f.Help})
				}
				if len(f.Envs) == 0 && f.Name != "help" {
					t.Errorf("%s --%s has no NIMBUS_* variable", n.Path(), f.Name)
				}
			}
			for _, ch := range n.Children {
				walk(ch)
			}
		}
		walk(top)
	}
	for e, us := range uses {
		for _, u := range us[1:] {
			if u.section != us[0].section && !crossEnv[e] {
				t.Errorf("%s is used by %s (%s) and %s (%s)", e, us[0].path, us[0].section, u.path, u.section)
			}
			if u.help != us[0].help && !sharedEnv[e] {
				t.Errorf("%s means different things for %s and %s", e, us[0].path, u.path)
			}
		}
	}
}
