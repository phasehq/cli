package main

import (
	// First: what becomes of the group Phase was started with is decided before
	// anything else of Phase's runs.
	_ "github.com/phasehq/cli/internal/tunnel/group/early"

	"github.com/phasehq/cli/cmd"
)

func main() {
	cmd.Execute()
}
