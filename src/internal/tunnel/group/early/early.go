// Package early makes Phase decide what becomes of the group it was started with
// before anything else of Phase's runs. It is imported for that alone, first, by
// the program itself. A test that plays the helper's own program decides for
// itself instead, and doesn't import it.
package early

import (
	"os"

	"github.com/phasehq/cli/internal/tunnel/group"
)

func init() { group.KeepOrDrop(group.EngineInvocation(os.Args)) }
