//go:build !darwin && !linux

package cmd

import (
	"errors"
	"testing"

	"github.com/phasehq/cli/internal/tunnel/helper"
	"github.com/spf13/cobra"
)

// There is no helper here, and nothing that checks who talks to one. None of the
// parts of phase up starts, whoever runs them and however: not the helper, as root
// or not, not the engine, and not the install.
func TestThePartsOfPhaseUpRefuseWhereThereIsNoHelper(t *testing.T) {
	if helper.Supported() {
		t.Fatal("a helper is supported here")
	}
	for _, command := range []*cobra.Command{tunnelHelperCmd, tunnelEngineCmd, tunnelInstallCmd, tunnelUninstallCmd} {
		if err := command.RunE(command, nil); !errors.Is(err, helper.ErrUnsupported) {
			t.Errorf("phase tunnel %s: %v", command.Name(), err)
		}
	}
	if _, err := tunnelEngineProgram(); !errors.Is(err, helper.ErrUnsupported) {
		t.Errorf("the engine has a program to start from: %v", err)
	}
}
