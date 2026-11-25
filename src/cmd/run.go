package cmd

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strings"

	"github.com/phasehq/cli/pkg/ai"
	"github.com/phasehq/cli/pkg/phase"
	phaseproxy "github.com/phasehq/cli/pkg/proxy"
	"github.com/phasehq/cli/pkg/util"
	sdk "github.com/phasehq/golang-sdk/v2/phase"
	"github.com/spf13/cobra"
)

var runCmd = &cobra.Command{
	Use:                "run <command>",
	Short:              "🚀 Run and inject secrets to your app",
	Args:               cobra.MinimumNArgs(1),
	DisableFlagParsing: false,
	RunE:               runRun,
}

func init() {
	runCmd.Flags().String("env", "", "Environment name")
	runCmd.Flags().String("app", "", "Application name")
	runCmd.Flags().String("app-id", "", "Application ID")
	runCmd.Flags().String("tags", "", "Filter by tags")
	runCmd.Flags().String("path", "/", "Path filter")
	runCmd.Flags().String("generate-leases", "true", "Generate leases for dynamic secrets")
	runCmd.Flags().Int("lease-ttl", 0, "Lease TTL in seconds")
	rootCmd.AddCommand(runCmd)
}

func runRun(cmd *cobra.Command, args []string) error {
	envName, _ := cmd.Flags().GetString("env")
	appName, _ := cmd.Flags().GetString("app")
	appID, _ := cmd.Flags().GetString("app-id")
	tags, _ := cmd.Flags().GetString("tags")
	path, _ := cmd.Flags().GetString("path")
	generateLeases, _ := cmd.Flags().GetString("generate-leases")
	leaseTTL, _ := cmd.Flags().GetInt("lease-ttl")

	// Block commands that dump env vars when invoked by AI agents
	command := strings.Join(args, " ")
	if ai.IsAIAgent() {
		if blocked, ok := ai.IsBlockedCommand(command); ok {
			return fmt.Errorf("command '%s' is blocked in AI mode to prevent secret exposure via environment variables. Use 'phase secrets get <key>' instead", blocked)
		}
	}

	if err := requireReservedSessionNames(); err != nil {
		return err
	}

	appName, envName, appID = phase.GetConfig(appName, envName, appID)

	p, err := phase.NewBackend()
	if err != nil {
		return err
	}
	if err := refuseAgentDynamicSecretFlags(cmd, p); err != nil {
		return err
	}
	// An Agent is the AI tool whether or not a harness was detected.
	if ai.AgentLogin() && !ai.IsAIAgent() {
		if blocked, ok := ai.IsBlockedCommand(command); ok {
			return fmt.Errorf("command '%s' is blocked in AI mode to prevent secret exposure via environment variables. Use 'phase secrets get <key>' instead", blocked)
		}
	}

	// Fetch secrets
	opts := sdk.GetOptions{
		EnvName: envName,
		AppName: appName,
		AppID:   appID,
		Tag:     tags,
		Path:    path,
		Dynamic: true,
		Lease:   util.ParseBoolFlag(generateLeases),
	}
	if cmd.Flags().Changed("lease-ttl") {
		opts.LeaseTTL = &leaseTTL
	}

	spinner := util.NewSpinner("Fetching secrets...")
	spinner.Start()
	allSecrets, err := p.Get(opts)
	spinner.Stop()
	if err != nil {
		return err
	}

	resolvedSecrets := map[string]string{}
	for _, secret := range allSecrets {
		resolvedSecrets[secret.Key] = secret.Value
	}
	skipped := skipReservedSessionVariables(resolvedSecrets)
	var injected []sdk.SecretResult
	for _, secret := range allSecrets {
		if _, kept := resolvedSecrets[secret.Key]; kept {
			injected = append(injected, secret)
		}
	}
	if err := protectSecrets(cmd.Context(), p, injected); err != nil {
		return err
	}

	// Print injection stats to stderr (matches Python CLI behavior)
	secretCount := len(resolvedSecrets)
	appLabel, envLabel := contextNames(p, allSecrets, appName, envName, appID)

	if path != "" && path != "/" {
		fmt.Fprintf(os.Stderr, "🚀 Injected %s secrets from Application: %s, Environment: %s, Path: %s\n",
			util.BoldMagentaErr(fmt.Sprintf("%d", secretCount)),
			util.BoldCyanErr(appLabel),
			util.BoldGreenErr(envLabel),
			util.BoldYellowErr(path))
	} else {
		fmt.Fprintf(os.Stderr, "🚀 Injected %s secrets from Application: %s, Environment: %s\n",
			util.BoldMagentaErr(fmt.Sprintf("%d", secretCount)),
			util.BoldCyanErr(appLabel),
			util.BoldGreenErr(envLabel))
	}
	if secretCount == 0 {
		fmt.Fprint(os.Stderr, emptyResultHint(path, tags, "inject", false))
	}
	if len(skipped) > 0 {
		fmt.Fprintf(os.Stderr, "Phase: did not inject %s: the Phase AI session reserves these names for its proxy and credentials.\n",
			strings.Join(skipped, ", "))
	}

	// Build environment: inherit current env and append secrets
	envSlice := os.Environ()
	for k, v := range resolvedSecrets {
		envSlice = append(envSlice, fmt.Sprintf("%s=%s", k, v))
	}

	// Execute command
	shell := util.GetDefaultShell()
	var c *exec.Cmd
	if len(shell) > 0 {
		c = exec.Command(shell[0], "-c", command)
	} else {
		c = exec.Command("sh", "-c", command)
	}
	c.Env = envSlice
	c.Stdout = os.Stdout
	c.Stderr = os.Stderr
	c.Stdin = os.Stdin

	if err := c.Run(); err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			os.Exit(exitErr.ExitCode())
		}
		return err
	}
	return nil
}

// requireReservedSessionNames refuses to run inside a Phase AI session that did
// not export its reserved names: without them phase run cannot tell which
// app secrets would replace a decoy, so it injects nothing rather than all.
func requireReservedSessionNames() error {
	if os.Getenv("PHASE_AI_ENABLED") != "1" {
		return nil
	}
	if _, present := os.LookupEnv(phaseproxy.ReservedEnvironmentKey); !present {
		return errors.New("The Phase AI session did not provide its reserved names (" + phaseproxy.ReservedEnvironmentKey +
			"), so phase run cannot keep app secrets from replacing its credentials; restart the harness session, or update Phase.")
	}
	return nil
}

// skipReservedSessionVariables removes, inside a Phase AI session, every
// secret whose name the session owns: proxy routing, trust settings, Phase
// runtime variables and the credential variables of the session's providers,
// which the session exports in PHASE_AI_RESERVED_ENV. Injecting one would
// replace a decoy with a live value or route traffic around the proxy. It
// returns the names it removed, sorted; outside a session it removes nothing.
func skipReservedSessionVariables(secrets map[string]string) []string {
	if os.Getenv("PHASE_AI_ENABLED") != "1" {
		return nil
	}
	reserved := phaseproxy.SplitReservedEnvironment(os.Getenv(phaseproxy.ReservedEnvironmentKey))
	var skipped []string
	for name := range secrets {
		if phaseproxy.ReservedRunEnvironmentKey(name, reserved) {
			skipped = append(skipped, name)
			delete(secrets, name)
		}
	}
	sort.Strings(skipped)
	return skipped
}

// refuseAgentDynamicSecretFlags refuses a dynamic-secret flag an Agent login
// set explicitly; the commands' own defaults stay silent.
func refuseAgentDynamicSecretFlags(cmd *cobra.Command, backend phase.SecretsBackend) error {
	if _, agent := backend.(*phase.AgentBackend); !agent {
		return nil
	}
	if cmd.Flags().Changed("lease-ttl") {
		return phase.ErrAgentDynamicSecrets
	}
	// Asking for no leases is what the Agent guide tells an Agent to do; only asking
	// for leases is refused.
	if cmd.Flags().Changed("generate-leases") {
		if value, _ := cmd.Flags().GetString("generate-leases"); util.ParseBoolFlag(value) {
			return phase.ErrAgentDynamicSecrets
		}
	}
	return nil
}
