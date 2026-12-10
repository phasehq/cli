package cmd

import (
	"fmt"
	"os"
	"strings"

	"github.com/phasehq/cli/internal/tunnel/owner"
	"github.com/phasehq/cli/pkg/ai"
)

// aiToolStartedThis names the AI tool that started this command, or "" when a
// person did. Tests replace it.
var aiToolStartedThis = aiToolAboveThisProcess

// aiToolAboveThisProcess reads the marker a tool sets in the environment of
// the commands it runs, then this process's parents (owner.ToolAbove), which
// a command cannot clear the way it can clear a variable.
func aiToolAboveThisProcess() string {
	if tool := ai.DetectAIAgent(); tool != "" {
		return tool
	}
	return owner.ToolAbove(os.Getpid())
}

// harnessForAITool is the harness phase ai enable sets up for an AI tool, by
// either name the tool goes by: its environment marker's or its process's. ""
// for a tool Phase has no integration for.
func harnessForAITool(tool string) string {
	switch strings.ToLower(strings.TrimSpace(tool)) {
	case "claude", ai.HarnessClaudeCode:
		return ai.HarnessClaudeCode
	case ai.HarnessCodex:
		return ai.HarnessCodex
	case ai.HarnessOpenCode:
		return ai.HarnessOpenCode
	case ai.HarnessCursor:
		return ai.HarnessCursor
	}
	return ""
}

// aiToolLabel is an AI tool as a person knows it, whichever name it came by.
func aiToolLabel(tool string) string {
	if target, found := ai.SkillTargetByID(harnessForAITool(tool)); found {
		return target.Name
	}
	return leakToolName(tool)
}

// errPersonOnly refuses a command that takes Phase out of an AI tool's path
// when a tool started it: a model must not be able to turn off what watches
// it. Turning Phase on is open to a tool, turning it off is not.
func errPersonOnly(command, effect, tool string) error {
	return fmt.Errorf("%s %s, so only a person may run it, and this command was started by %s. Ask the human to run it in a terminal of their own.", command, effect, aiToolLabel(tool))
}
