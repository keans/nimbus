// Command nimbus is a WireGuard mesh network: coordination server and node
// agent in one binary.
package main

import (
	"fmt"
	"os"

	"github.com/alecthomas/kong"

	"github.com/keans/nimbus/internal/cli"
)

func main() {
	var c cli.CLI
	var opts []kong.Option
	if path := cli.ConfigPath(os.Args[1:]); path != "" {
		r, err := cli.LoadConfig(path)
		if err != nil {
			fmt.Fprintln(os.Stderr, "nimbus:", err)
			os.Exit(1)
		}
		opts = append(opts, kong.Resolvers(r))
	}
	ctx := kong.Parse(&c, append(opts,
		kong.Name("nimbus"),
		kong.Description("A WireGuard mesh network with a central coordination server."),
		kong.UsageOnError(),
		kong.ConfigureHelp(kong.HelpOptions{Compact: true}),
		cli.Vars(),
		cli.HelpGroups(),
	)...)
	ctx.FatalIfErrorf(ctx.Run(&c.Globals))
}
