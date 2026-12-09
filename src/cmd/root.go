package cmd

import (
	"errors"
	"fmt"
	"os"

	"github.com/phasehq/cli/pkg/config"
	phaseerrors "github.com/phasehq/cli/pkg/errors"
	"github.com/phasehq/cli/pkg/phase"
	"github.com/phasehq/cli/pkg/version"
	"github.com/spf13/cobra"
)

const phaseASCii = `
             /$$
            | $$
    /$$$$$$ | $$$$$$$   /$$$$$$   /$$$$$$$  /$$$$$$
   /$$__  $$| $$__  $$ |____  $$ /$$_____/ /$$__  $$
  | $$  \ $$| $$  \ $$  /$$$$$$$|  $$$$$$ | $$$$$$$$
  | $$  | $$| $$  | $$ /$$__  $$ \____  $$| $$_____/
  | $$$$$$$/| $$  | $$|  $$$$$$$ /$$$$$$$/|  $$$$$$$
  | $$____/ |__/  |__/ \_______/|_______/  \_______/
  | $$
  |__/
`

const description = "Keep Secrets."

var rootCmd = &cobra.Command{
	Use:           "phase",
	Short:         description,
	Long:          description + "\n" + phaseASCii,
	SilenceUsage:  true,
	SilenceErrors: true,
}

func Execute() {
	// Only the real program signs its requests with the device key: a test
	// that runs a command in process never reads a keystore or a key file
	// it did not set up.
	enableRequestSigning()
	if err := rootCmd.Execute(); err != nil {
		if code, ok := phaseCLIExitCode(err); ok {
			os.Exit(code)
		}
		fmt.Fprintf(os.Stderr, "Error: %s\n", phaseerrors.FormatSDKError(err))
		os.Exit(1)
	}
}

type phaseCLIExitCoder interface {
	error
	phaseCLIExitCode() int
}

func phaseCLIExitCode(err error) (int, bool) {
	var exitCoder phaseCLIExitCoder
	if !errors.As(err, &exitCoder) {
		return 0, false
	}
	code := exitCoder.phaseCLIExitCode()
	if code < 1 {
		code = 1
	}
	return code, true
}

func init() {
	// Honor PHASE_VERIFY_SSL=False before any command runs so it applies to
	// every network call — including pre-auth flows like
	// `phase auth --mode aws-iam` / `--mode azure` that don't go through
	// NewPhase(). The SDK caches its HTTP client on first use, so this must
	// happen before any request is made.
	// The root hook runs for every command, including subcommands that define
	// their own hook, because hooks are traversed.
	cobra.EnableTraverseRunHooks = true
	rootCmd.PersistentPreRun = func(cmd *cobra.Command, _ []string) { noticeStaleSkill(cmd) }
	config.ConfigureSSLVerification()
	phase.ConfigureUserAgent()

	rootCmd.Version = version.Version
	rootCmd.SetVersionTemplate("{{ .Version }}\n")

	// Add emojis to built-in cobra commands
	rootCmd.InitDefaultCompletionCmd()
	if completionCmd, _, _ := rootCmd.Find([]string{"completion"}); completionCmd != nil {
		completionCmd.Short = "⌨️\u200A\u200A" + completionCmd.Short
	}
	rootCmd.InitDefaultHelpCmd()
	if helpCmd, _, _ := rootCmd.Find([]string{"help"}); helpCmd != nil {
		helpCmd.Short = "🤷\u200A" + helpCmd.Short
	}
}
