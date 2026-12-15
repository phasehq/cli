// Package deviceinfo reads what a person needs to recognise this machine on
// the Console's login approval page: its name, model, chip, system and the
// kind of session the CLI is running in. Everything is read without cgo.
//
// It never reads a serial number, a hardware UUID or a network card address,
// and nothing here is proof of anything: the Console shows these values, it
// does not trust them.
package deviceinfo

import (
	"context"
	"os"
	"os/exec"
	"os/user"
	"runtime"
	"strings"
	"time"
	"unicode"
)

// The kinds of machine the Console knows.
const (
	KindLaptop    = "laptop"
	KindDesktop   = "desktop"
	KindServer    = "server"
	KindVM        = "vm"
	KindContainer = "container"
	KindUnknown   = "unknown"
)

// The longest value the Console takes for each field, in characters.
const (
	maxName      = 64
	maxOS        = 32
	maxOSVersion = 64
	maxArch      = 16
	maxModel     = 64
	maxChip      = 64
	maxModelID   = 32
	maxHostname  = 128
	maxUser      = 64
	maxTerminal  = 32
)

// toolTimeout bounds a system tool this package runs.
const toolTimeout = 3 * time.Second

// Details describes this machine and session.
type Details struct {
	// Name is the machine's own name: the computer name on a Mac or Windows,
	// the hostname on Linux.
	Name      string
	OS        string
	OSVersion string
	Arch      string
	// Kind is one of the Kind constants.
	Kind     string
	Model    string
	Chip     string
	ModelID  string
	Hostname string
	User     string
	// Terminal is the terminal program, when it says which it is.
	Terminal string
	// SSH, Container and CI say what kind of session this is.
	SSH       bool
	Container bool
	CI        bool
}

// system is what the readers ask the machine. Tests replace all of it, so a
// reader never touches the machine a test runs on.
type system struct {
	goos, goarch string
	env          func(string) string
	hostname     func() (string, error)
	username     func() string
	// root is where the Linux readers find /etc, /sys, /proc and /run.
	root string
	// run runs a system tool and returns what it printed.
	run func(ctx context.Context, name string, arguments ...string) ([]byte, error)
	// sysctl reads a kernel value by name, on systems that have them.
	sysctl func(name string) (string, bool)
	// sysctlFlag reads a kernel value that is 0 or 1.
	sysctlFlag func(name string) bool
	// registry reads a value of the Windows registry under HKEY_LOCAL_MACHINE.
	registry func(key, value string) (string, bool)
	// battery says whether the machine has one, and whether that is known.
	battery func() (present, known bool)
}

func realSystem() system {
	return system{
		goos:     runtime.GOOS,
		goarch:   runtime.GOARCH,
		env:      os.Getenv,
		hostname: os.Hostname,
		username: currentUsername,
		root:     "/",
		run: func(ctx context.Context, name string, arguments ...string) ([]byte, error) {
			command := exec.CommandContext(ctx, name, arguments...)
			// A tool that starts children of its own leaves them holding
			// its output when it is stopped: without this, the wait goes on
			// until they end, however long the context allowed.
			command.WaitDelay = time.Second
			return command.Output()
		},
		sysctl:     sysctlString,
		sysctlFlag: sysctlFlag,
		registry:   registryString,
		battery:    batteryState,
	}
}

func currentUsername() string {
	current, err := user.Current()
	if err != nil {
		return ""
	}
	return current.Username
}

// Collect reads this machine's details. It never fails: what cannot be read
// is left empty, and the kind falls back to "unknown".
func Collect() Details { return realSystem().collect() }

func (s system) collect() Details {
	hostname, _ := s.hostname()
	details := Details{
		Arch:     s.goarch,
		Kind:     KindUnknown,
		Hostname: hostname,
		User:     plainUsername(s.username()),
		Terminal: terminalProgram(s.env),
		SSH:      s.env("SSH_CONNECTION") != "" || s.env("SSH_CLIENT") != "" || s.env("SSH_TTY") != "",
		CI:       runningInCI(s.env),
	}
	switch s.goos {
	case "darwin":
		s.readMac(&details)
	case "linux":
		s.readLinux(&details)
	case "windows":
		s.readWindows(&details)
	default:
		s.readOther(&details)
	}
	if details.Name == "" {
		details.Name = strings.TrimSuffix(details.Hostname, ".local")
	}
	if details.Container {
		details.Kind = KindContainer
	}
	return details.clean()
}

// clean makes every value fit for the Console: no control or invisible
// characters, single spaces, and no longer than its field allows.
func (d Details) clean() Details {
	d.Name = Clean(d.Name, maxName)
	d.OS = Clean(d.OS, maxOS)
	d.OSVersion = Clean(d.OSVersion, maxOSVersion)
	d.Arch = Clean(d.Arch, maxArch)
	d.Model = Clean(d.Model, maxModel)
	d.Chip = Clean(d.Chip, maxChip)
	d.ModelID = Clean(d.ModelID, maxModelID)
	d.Hostname = Clean(d.Hostname, maxHostname)
	d.User = Clean(d.User, maxUser)
	d.Terminal = Clean(d.Terminal, maxTerminal)
	switch d.Kind {
	case KindLaptop, KindDesktop, KindServer, KindVM, KindContainer:
	default:
		d.Kind = KindUnknown
	}
	return d
}

// Clean removes control characters and invisible formatting characters (the
// ones that reorder or hide text), folds runs of white space into one space,
// trims, and cuts the value to at most limit characters.
func Clean(value string, limit int) string {
	var cleaned strings.Builder
	space := false
	for _, r := range value {
		switch {
		case unicode.IsSpace(r):
			space = cleaned.Len() > 0
			continue
		case unicode.IsControl(r), unicode.Is(unicode.Cf, r), r == unicode.ReplacementChar:
			continue
		}
		if space {
			cleaned.WriteByte(' ')
			space = false
		}
		cleaned.WriteRune(r)
	}
	runes := []rune(cleaned.String())
	if len(runes) > limit {
		runes = runes[:limit]
	}
	return strings.TrimSpace(string(runes))
}

// plainUsername drops a Windows domain ("DOMAIN\user").
func plainUsername(name string) string {
	if index := strings.LastIndexAny(name, `\/`); index >= 0 {
		name = name[index+1:]
	}
	return name
}

// terminalProgram names the terminal program from what it sets in the
// environment. Only the name of the program is taken, never anything else.
func terminalProgram(env func(string) string) string {
	known := map[string]string{
		"apple_terminal": "Terminal",
		"iterm.app":      "iTerm",
		"vscode":         "VS Code",
		"warpterminal":   "Warp",
		"wezterm":        "WezTerm",
		"ghostty":        "Ghostty",
		"hyper":          "Hyper",
		"tabby":          "Tabby",
		"zed":            "Zed",
		"rio":            "Rio",
		"tmux":           "tmux",
		"mintty":         "mintty",
	}
	if program := strings.TrimSpace(env("TERM_PROGRAM")); program != "" {
		if name, ok := known[strings.ToLower(program)]; ok {
			return name
		}
		return program
	}
	switch {
	case env("WT_SESSION") != "":
		return "Windows Terminal"
	case env("KITTY_WINDOW_ID") != "":
		return "kitty"
	case env("ALACRITTY_WINDOW_ID") != "" || env("ALACRITTY_SOCKET") != "":
		return "Alacritty"
	case env("KONSOLE_VERSION") != "":
		return "Konsole"
	case env("GNOME_TERMINAL_SCREEN") != "" || env("GNOME_TERMINAL_SERVICE") != "":
		return "GNOME Terminal"
	case strings.HasPrefix(env("TERMINAL_EMULATOR"), "JetBrains"):
		return "JetBrains"
	case env("TMUX") != "":
		return "tmux"
	}
	return ""
}

// runningInCI recognises the continuous integration systems that say so.
func runningInCI(env func(string) string) bool {
	if value := strings.ToLower(strings.TrimSpace(env("CI"))); value != "" && value != "false" && value != "0" {
		return true
	}
	for _, name := range []string{
		"GITHUB_ACTIONS", "GITLAB_CI", "BUILDKITE", "CIRCLECI", "JENKINS_URL", "TEAMCITY_VERSION",
		"TF_BUILD", "BITBUCKET_BUILD_NUMBER", "CODEBUILD_BUILD_ID", "TRAVIS", "DRONE",
	} {
		if env(name) != "" {
			return true
		}
	}
	return false
}

// readOther fills in what any other system can say about itself.
func (s system) readOther(details *Details) {
	names := map[string]string{"freebsd": "FreeBSD", "openbsd": "OpenBSD", "netbsd": "NetBSD", "dragonfly": "DragonFly BSD"}
	details.OS = names[s.goos]
	if details.OS == "" {
		details.OS = s.goos
	}
	if release, ok := s.sysctl("kern.osrelease"); ok {
		details.OSVersion = release
	}
	if chip, ok := s.sysctl("hw.model"); ok {
		details.Chip = chip
	}
}

// virtualMachineMarkers are the names hypervisors and clouds give the
// machines they make, as they show in a maker or product name.
var virtualMachineMarkers = []string{
	"vmware", "virtualbox", "innotek", "qemu", "kvm", "xen", "bochs", "parallels", "virtual machine",
	"hyper-v", "amazon ec2", "google compute engine", "digitalocean", "droplet", "hetzner", "openstack",
	"linode", "akamai", "vultr", "scaleway", "upcloud", "oracle cloud", "alibaba cloud", "bhyve",
	"apple virtualization", "cloud hypervisor", "firecracker", "nutanix", "proxmox",
}

func looksVirtual(names ...string) bool {
	joined := strings.ToLower(strings.Join(names, " "))
	for _, marker := range virtualMachineMarkers {
		if strings.Contains(joined, marker) {
			return true
		}
	}
	return false
}

// placeholderValues are what firmware reports when its maker filled nothing in.
var placeholderValues = map[string]bool{
	"": true, "none": true, "n/a": true, "na": true, "default string": true, "not specified": true,
	"not applicable": true, "to be filled by o.e.m.": true, "o.e.m.": true, "oem": true,
	"system product name": true, "system manufacturer": true, "system version": true,
	"unknown": true, "unspecified": true, "invalid": true, "0": true,
}

// firmwareValue is a firmware string, or empty when it is a placeholder.
func firmwareValue(value string) string {
	value = strings.TrimSpace(value)
	if placeholderValues[strings.ToLower(value)] {
		return ""
	}
	return value
}

// makerName shortens a maker's legal name to the name people know it by.
func makerName(maker string) string {
	maker = firmwareValue(maker)
	for _, suffix := range []string{", Inc.", " Inc.", " Inc", " Corporation", " Corp.", " Co., Ltd.", " Co.,Ltd.", ", Ltd.", " Ltd.", " GmbH", " LLC"} {
		if len(maker) > len(suffix) && strings.EqualFold(maker[len(maker)-len(suffix):], suffix) {
			maker = strings.TrimSpace(maker[:len(maker)-len(suffix)])
		}
	}
	known := map[string]string{
		"lenovo": "Lenovo", "asustek computer": "ASUS", "hewlett-packard": "HP", "hp": "HP",
		"micro-star international": "MSI", "dell": "Dell", "acer": "Acer", "microsoft": "Microsoft",
	}
	if name, ok := known[strings.ToLower(maker)]; ok {
		return name
	}
	return maker
}

// modelName joins a maker and a product into one model, without saying the
// maker twice.
func modelName(maker, product string) string {
	maker, product = makerName(maker), firmwareValue(product)
	switch {
	case maker == "":
		return product
	case product == "":
		return maker
	case strings.HasPrefix(strings.ToLower(product), strings.ToLower(maker)):
		return product
	}
	return maker + " " + product
}
