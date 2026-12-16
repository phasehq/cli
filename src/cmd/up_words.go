package cmd

import goruntime "runtime"

// upWording is what phase up calls the machine it runs on, and the system that
// asks for the password. On a Mac they are the Mac's own words.
type upWording struct {
	// machine is the machine, as in "on this Mac".
	machine string
	// passwordNotice is said just before the system asks for the password.
	passwordNotice string
	// installed is said once the helper is in place.
	installed string
	// removing is said before the helper is removed.
	removing string
	// unfound is whose traffic gets no credential, in phase up's own description.
	unfound string
	// unfoundExample ends the status line about such traffic.
	unfoundExample string
}

func upWordsFor(goos string) upWording {
	if goos == "darwin" {
		return upWording{
			machine:        "this Mac",
			passwordNotice: "macOS will ask for your password now.",
			installed:      "✅ Installed. It starts with your Mac, and does nothing until phase up.",
			removing:       "Removing the Phase helper. macOS will ask for your password.",
			unfound:        "traffic whose program can't be found on this Mac, such as a virtual machine's on macOS's shared network, goes through without them.",
			unfoundExample: ", as with a virtual machine on macOS's shared network",
		}
	}
	return upWording{
		machine:        "this machine",
		passwordNotice: "sudo will ask for your password now.",
		installed:      "✅ Installed. It starts with this machine where systemd runs it, and does nothing until phase up.",
		removing:       "Removing the Phase helper. sudo will ask for your password.",
		unfound:        "traffic whose program can't be found on this machine, or that runs as another user, goes through without them.",
		unfoundExample: "",
	}
}

// upWords are this system's. Tests replace them.
var upWords = upWordsFor(goruntime.GOOS)

// upLong is phase up's own description of itself.
func upLong(words upWording) string {
	return "Send this machine's traffic through Phase, with no proxy settings in any program. " +
		"Traffic for your Connections' hosts goes to the Phase credential proxy, which swaps decoys for real credentials. " +
		"The model traffic of the AI coding tools Phase knows is read for those tools' own processes, " +
		"so that a secret value Phase handed out is replaced before it reaches a model. " +
		"Everything else passes through unread. " + otherProxyNote + " " +
		"Only your own programs get your Connections' credentials: " + words.unfound + " " +
		"Your local network and other VPNs, such as Tailscale, keep their own routes. " +
		"The first run installs a small helper, which asks for your password once."
}

// unsupportedHere is said where phase up has no helper.
const unsupportedHere = "phase up is only available on macOS and Linux for now"
