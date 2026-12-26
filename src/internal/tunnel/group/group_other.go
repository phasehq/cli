//go:build !linux

// Package group decides, as a program starts, what becomes of the group it was
// started with. Only Linux gives a program one: see group_linux.go.
package group

// EngineInvocation reports whether a program was started as the engine.
func EngineInvocation(arguments []string) bool {
	return len(arguments) >= 3 && arguments[1] == "tunnel" && arguments[2] == "engine"
}

// KeepOrDrop does nothing here.
func KeepOrDrop(bool) {}
