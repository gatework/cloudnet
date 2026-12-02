package main

import (
	"context"
	"os"

	"github.com/gatework/cloudnet/cli/internal/app"
	netcli "github.com/gatework/netops/cli"
)

func main() {
	os.Exit(netcli.RunProcess(func(ctx context.Context) int { return app.Run(ctx, os.Args[1:], os.Stdout, os.Stderr) }))
}
