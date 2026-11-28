package owner

// A command an AI tool runs is not the tool: it is a shell's child, and the shell is
// the tool's. ToolAbove walks up a process's parents to the nearest one that is a
// tool, so that a command can be put down to the tool that started it.

// maxAbove bounds the walk. A command is a handful of processes below its tool.
const maxAbove = 64

// parentOf reads one process: its parent, and the tool it is, or "" when it is none
// or can't be read (another user's program is no tool of this user's). Tests
// replace it.
var parentOf = systemParent

// ToolAbove names the AI tool a process is or was started by, as Identify names it,
// or "" when no tool is above it, or the process can't be read.
func ToolAbove(pid int) string {
	for depth := 0; depth < maxAbove && pid > 1; depth++ {
		parent, tool, err := parentOf(pid)
		if err != nil {
			return ""
		}
		if tool != "" {
			return tool
		}
		pid = parent
	}
	return ""
}
