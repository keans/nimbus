package cli

import (
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/keans/nimbus/internal/proto"
)

// ACLCmd manages the access policy (ADR-0038).
type ACLCmd struct {
	Show  ACLShowCmd  `cmd:"" default:"1" help:"Print the access policy."`
	Set   ACLSetCmd   `cmd:"" help:"Replace the access policy with a YAML or JSON file."`
	Clear ACLClearCmd `cmd:"" help:"Remove the access policy: every node may reach every other again."`
	Test  ACLTestCmd  `cmd:"" help:"Explain whether a node may reach a node, an address or the internet."`
}

// ACLShowCmd prints the policy.
type ACLShowCmd struct {
	adminFlags `embed:""`
}

// Run prints the policy.
func (c *ACLShowCmd) Run(*Globals) error {
	var p proto.AdminPolicy
	if err := c.call(http.MethodGet, proto.AdminPathACL, nil, &p); err != nil {
		return err
	}
	if c.JSON {
		return printJSON(p)
	}
	if p.Policy == nil {
		fmt.Println("# no access policy: every node may reach every other node, every approved subnet and exit node")
		return nil
	}
	printBindings(p)
	return yaml.NewEncoder(os.Stdout).Encode(p.Policy)
}

func printBindings(p proto.AdminPolicy) {
	fmt.Printf("# set %s; %d rules, everything else is denied\n", p.UpdatedAt.Local().Format("2006-01-02 15:04"), len(p.Policy.Rules))
	for _, h := range slices.Sorted(maps.Keys(p.Bindings)) {
		fmt.Printf("# %s is node %s\n", safe(h), safe(p.Bindings[h]))
	}
}

// ACLSetCmd replaces the policy.
type ACLSetCmd struct {
	adminFlags `embed:""`
	File       string `arg:"" type:"existingfile" help:"Policy file: a list of rules with from, to and ports (see docs/acl.example.yaml)."`
}

// Run reads and sends the policy.
func (c *ACLSetCmd) Run(*Globals) error {
	b, err := os.ReadFile(c.File)
	if err != nil {
		return err
	}
	var p proto.Policy
	dec := yaml.NewDecoder(strings.NewReader(string(b)))
	dec.KnownFields(true)
	if err := dec.Decode(&p); err != nil {
		return fmt.Errorf("%s: %w", c.File, err)
	}
	if err := proto.ValidatePolicy(&p); err != nil {
		return fmt.Errorf("%s: %w", c.File, err)
	}
	if len(p.Rules) == 0 {
		return errors.New("the policy has no rules and would deny everything; use 'nimbus acl clear' to allow everything")
	}
	var out proto.AdminPolicy
	if err := c.call(http.MethodPost, proto.AdminPathACL, proto.AdminPolicy{Policy: &p}, &out); err != nil {
		return err
	}
	if c.JSON {
		return printJSON(out)
	}
	printBindings(out)
	fmt.Println("access policy set; nodes apply it with their next network map")
	return nil
}

// ACLClearCmd removes the policy.
type ACLClearCmd struct {
	adminFlags `embed:""`
}

// Run removes the policy.
func (c *ACLClearCmd) Run(*Globals) error {
	if err := c.call(http.MethodPost, proto.AdminPathACL, proto.AdminPolicy{}, nil); err != nil {
		return err
	}
	fmt.Println("access policy removed: every node may reach every other node")
	return nil
}

// ACLTestCmd asks the server.
type ACLTestCmd struct {
	adminFlags `embed:""`
	From       string `arg:"" help:"Node id, hostname or public key."`
	To         string `arg:"" help:"Node, address (overlay or behind a subnet route), 'exit' or 'exit:<node>'."`
	Port       string `arg:"" optional:"" help:"tcp:<port>, udp:<port> or icmp; without it, any traffic."`
}

// Run prints the answer and fails if access is denied, for scripts.
func (c *ACLTestCmd) Run(*Globals) error {
	var res proto.AdminACLTestResponse
	if err := c.call(http.MethodPost, proto.AdminPathACLTest, proto.AdminACLTestRequest{From: c.From, To: c.To, Port: c.Port}, &res); err != nil {
		return err
	}
	if c.JSON {
		if err := printJSON(res); err != nil {
			return err
		}
	} else {
		fmt.Println(safe(res.Reason))
	}
	if !res.Allowed {
		os.Exit(1)
	}
	return nil
}

// NodesTagsCmd sets a node's tags (ADR-0038).
type NodesTagsCmd struct {
	adminFlags `embed:""`
	Node       string   `arg:"" help:"Node id, hostname or public key."`
	Tags       []string `arg:"" optional:"" help:"Tags for access rules, e.g. web db; 'none' removes them. Without any, show them."`
}

// Run sets or shows the tags.
func (c *NodesTagsCmd) Run(*Globals) error {
	var n proto.AdminNode
	if len(c.Tags) == 0 {
		var err error
		if n, err = c.findNode(c.Node); err != nil {
			return err
		}
	} else {
		tags := c.Tags
		if len(tags) == 1 && strings.EqualFold(tags[0], "none") {
			tags = nil
		}
		if err := c.call(http.MethodPost, proto.AdminPathTags, proto.AdminTagsRequest{Node: c.Node, Tags: tags}, &n); err != nil {
			return err
		}
	}
	if c.JSON {
		return printJSON(n)
	}
	fmt.Printf("%s: %s\n", safe(n.Hostname), tagList(n.Tags))
	return nil
}

func tagList(tags []string) string {
	if len(tags) == 0 {
		return "-"
	}
	out := make([]string, len(tags))
	for i, t := range tags {
		out[i] = "tag:" + safe(t)
	}
	return strings.Join(out, ",")
}
