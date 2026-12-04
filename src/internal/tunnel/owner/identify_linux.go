//go:build linux

package owner

// On Linux a program's executable is read from the kernel, which names the file
// itself, never the link it was started by. So a tool that npm installs is known
// here by the file inside its package, where on a Mac it is known by the name on
// PATH. These are the forms seen in real installs (npm, 28 November 2026):
//
//	claude    .../node_modules/@anthropic-ai/claude-code/bin/claude.exe
//	opencode  .../node_modules/opencode-ai/bin/opencode.exe
//
// Both are native programs, whatever their names say. Codex's npm package starts
// a native program named codex from inside itself, which the table has already.
// Outside its package, a file of the same name is some other program.
var linuxForms = map[string][]Match{
	"claude":   {{File: "claude.exe", Path: "/@anthropic-ai/claude-code/"}},
	"opencode": {{File: "opencode.exe", Path: "/opencode-ai/"}},
}

func init() {
	for index, tool := range Tools {
		Tools[index].Match = append(tool.Match, linuxForms[tool.Name]...)
	}
}
