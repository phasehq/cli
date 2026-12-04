//go:build linux

package helper

import (
	"bytes"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"

	"github.com/phasehq/cli/internal/tunnel"
)

// The rules are what decides which traffic is captured, so their shape is pinned:
// a lookup with Phase's mark skips them, a socket with the tunnel's address stays
// in the tunnel, and only a socket with no source yet is given to it, after the
// main table's more specific routes.
func TestTheRulesCaptureOnlyNewConnections(t *testing.T) {
	for _, family := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		rules := phaseRules(family)
		first, last := rules[0], rules[len(rules)-1]
		if first.Mark != tunnel.RouteMark || first.Mask == nil || *first.Mask != tunnel.RouteMarkMask || first.Goto != last.Priority {
			t.Errorf("family %d: the first rule doesn't send a marked lookup past the others: %v", family, first)
		}
		tables := 0
		for _, rule := range rules {
			if rule.Priority < rulePriority || rule.Priority > rulePriority+ruleSpan || rule.Family != family {
				t.Errorf("family %d: a rule sits outside Phase's priorities: %v", family, rule)
			}
			if rule.Table == captureTable {
				tables++
				// Only what this machine sends itself, never what it forwards.
				if rule.IifName != "lo" {
					t.Errorf("family %d: a rule would capture forwarded traffic: %v", family, rule)
				}
			}
		}
		if tables != 2 {
			t.Errorf("family %d: %d rules lead to Phase's table", family, tables)
		}
	}
	// IPv4 names the missing source; IPv6 can't, and sends every source that is
	// there past the rules instead.
	for _, rule := range phaseRules(netlink.FAMILY_V4) {
		if rule.Table == captureTable && rule.Src == nil {
			t.Errorf("an IPv4 rule would capture a socket whatever its source: %v", rule)
		}
	}
	skipped := 0
	for _, rule := range phaseRules(netlink.FAMILY_V6) {
		if rule.Src != nil && rule.Goto >= 0 {
			skipped++
		}
	}
	if skipped != 2 {
		t.Errorf("%d IPv6 rules send a socket with a source past the capture", skipped)
	}
}

// What Phase adds to a resolver file comes out again byte for byte, whatever the
// file held, and whatever was added to it meanwhile is kept.
func TestTheResolverFileIsLeftAsItWas(t *testing.T) {
	for name, original := range map[string]string{
		"an ordinary file":      "# made by something\nsearch example.com\nnameserver 192.0.2.53\nnameserver 192.0.2.54\noptions edns0 trust-ad\n",
		"servers taken in turn": "nameserver 192.0.2.53\noptions timeout:2 rotate attempts:3\nnameserver 192.0.2.54\n",
		"rotate alone":          "nameserver 192.0.2.53\noptions rotate\n",
		"no newline at the end": "nameserver 192.0.2.53",
		"an empty file":         "",
	} {
		// Where every server is asked at once, the others are set aside too, and
		// come back the same.
		alone := addPhaseBlock([]byte(original), false, true)
		servers := 0
		for _, line := range strings.Split(string(alone), "\n") {
			if nameserverEntry.MatchString(line) {
				servers++
			}
		}
		if servers != 1 || !hasPhaseBlock(alone) {
			t.Errorf("%s: %d servers are asked where only Phase's should be:\n%s", name, servers, alone)
		}
		if restored := stripPhaseBlock(alone); string(restored) != original && original != "nameserver 192.0.2.53" {
			t.Errorf("%s: with the others set aside, the file came back as %q", name, restored)
		}
		added := addPhaseBlock([]byte(original), false, false)
		lines := strings.Split(string(added), "\n")
		if !hasPhaseBlock(added) || lines[1] != "nameserver "+tunnel.DNSAddress.String() {
			t.Errorf("%s: Phase's resolver isn't first:\n%s", name, added)
		}
		for _, line := range lines {
			if fields := strings.Fields(line); len(fields) > 0 && fields[0] == "options" && containsWord(fields, "rotate") {
				t.Errorf("%s: servers are still taken in turn:\n%s", name, added)
			}
		}
		if restored := stripPhaseBlock(added); string(restored) != original {
			t.Errorf("%s: the file came back as %q", name, restored)
		}
		// Whatever manages the file adds a server while Phase's block is there.
		later := append(append([]byte(nil), added...), []byte("nameserver 192.0.2.99\n")...)
		want := original + "nameserver 192.0.2.99\n"
		if !strings.HasSuffix(original, "\n") && original != "" {
			want = original + "\n" + "nameserver 192.0.2.99\n"
			later = append(append([]byte(nil), added...), []byte("\nnameserver 192.0.2.99\n")...)
		}
		if restored := stripPhaseBlock(later); string(restored) != want {
			t.Errorf("%s: a line added meanwhile was lost: %q", name, restored)
		}
	}
}

// With a plain resolver file the helper writes into the file that is there, and
// takes out only its own lines. A file it had to make is removed again.
func TestTheResolverFileIsEditedInPlace(t *testing.T) {
	directory := t.TempDir()
	real := filepath.Join(directory, "real.conf")
	link := filepath.Join(directory, "resolv.conf")
	original := "nameserver 192.0.2.53\n"
	if err := os.WriteFile(real, []byte(original), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	restore, restoreTools := resolvConfPath, resolvectlPaths
	resolvConfPath, resolvectlPaths = link, []string{filepath.Join(directory, "none")}
	t.Cleanup(func() { resolvConfPath, resolvectlPaths = restore, restoreTools })

	installed, err := (Linux{}).InstallResolvers([]string{"api.example.com", "not a name"})
	if err != nil || len(installed) != 1 || installed[0] != "api.example.com" {
		t.Fatalf("installed %v, %v", installed, err)
	}
	if info, err := os.Lstat(link); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("the link was replaced: %v", err)
	}
	content, _ := os.ReadFile(real)
	if !hasPhaseBlock(content) || !bytes.HasSuffix(content, []byte(original)) {
		t.Fatalf("the file holds %q", content)
	}
	(Linux{}).RemoveResolvers()
	if content, _ := os.ReadFile(real); string(content) != original {
		t.Fatalf("after removal the file holds %q", content)
	}

	// No file at all: one is made, and goes again.
	resolvConfPath = filepath.Join(directory, "absent.conf")
	if _, err := (Linux{}).InstallResolvers([]string{"api.example.com"}); err != nil {
		t.Fatal(err)
	}
	if content, err := os.ReadFile(resolvConfPath); err != nil || !hasPhaseBlock(content) {
		t.Fatalf("the file that was made holds %q (%v)", content, err)
	}
	(Linux{}).RemoveResolvers()
	if _, err := os.Stat(resolvConfPath); !os.IsNotExist(err) {
		t.Fatalf("the file that was made is still there: %v", err)
	}
}

// Whether every DNS server is asked at once is read from the loader the machine's
// own programs ask for, whatever other loaders are installed beside it.
func TestTheCLibraryIsReadFromTheMachinesOwnPrograms(t *testing.T) {
	loaders := map[string]string{
		"/bin/sh":      "/lib/ld-musl-aarch64.so.1",
		"/bin/dash":    "/lib/ld-linux-aarch64.so.1",
		"/bin/bash":    "/lib64/ld-linux-x86-64.so.2",
		"/bin/static":  "",
		"/bin/musl-86": "/lib/ld-musl-x86_64.so.1",
	}
	loader := func(path string) (string, error) {
		named, ok := loaders[path]
		if !ok {
			return "", os.ErrNotExist
		}
		return named, nil
	}
	for name, c := range map[string]struct {
		programs []string
		want     bool
	}{
		"a musl machine, as Alpine is, with or without glibc's loader beside it": {[]string{"/bin/sh"}, true},
		"a glibc machine":                               {[]string{"/bin/dash"}, false},
		"a glibc machine on another processor":          {[]string{"/bin/bash"}, false},
		"the first program that names a loader decides": {[]string{"/bin/missing", "/bin/static", "/bin/musl-86", "/bin/dash"}, true},
		"and so it does when that one is glibc's":       {[]string{"/bin/static", "/bin/dash", "/bin/sh"}, false},
		"nothing to go by":                              {[]string{"/bin/missing", "/bin/static"}, true},
	} {
		if got := asksEveryServerBy(c.programs, loader); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
	// A real program: this test, which is built to need no loader, and the
	// machine's shell, which names one where it isn't built that way too.
	if self, err := os.Executable(); err == nil {
		if named, err := programLoader(self); err != nil || (named != "" && !strings.Contains(named, "ld-")) {
			t.Errorf("this test's loader: %q, %v", named, err)
		}
	}
	if named, err := programLoader("/bin/sh"); err == nil && named != "" && !strings.Contains(named, "ld-") {
		t.Errorf("the shell's loader: %q", named)
	}
	if _, err := programLoader("/etc/hostname"); err == nil {
		t.Error("a file that is no program was read as one")
	}
}

// systemd-resolved is used only where it is what programs ask.
func TestResolvedIsUsedOnlyWhereProgramsAskIt(t *testing.T) {
	directory := t.TempDir()
	tool := filepath.Join(directory, "resolvectl")
	if err := os.WriteFile(tool, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, "resolv.conf")
	restorePath, restoreTools := resolvConfPath, resolvectlPaths
	resolvConfPath, resolvectlPaths = path, []string{tool}
	t.Cleanup(func() { resolvConfPath, resolvectlPaths = restorePath, restoreTools })
	for content, want := range map[string]bool{
		"nameserver 127.0.0.53\noptions edns0\n":                               true,
		"nameserver 127.0.0.53\nnameserver 192.0.2.53\n":                       false,
		"nameserver 192.0.2.53\n":                                              false,
		"search example.com\n":                                                 false,
		string(addPhaseBlock([]byte("nameserver 127.0.0.53\n"), false, false)): true,
	} {
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		if got := resolvedInUse(); got != want {
			t.Errorf("%q: %v", content, got)
		}
	}
	resolvectlPaths = []string{filepath.Join(directory, "none")}
	_ = os.WriteFile(path, []byte("nameserver 127.0.0.53\n"), 0o644)
	if resolvedInUse() {
		t.Error("resolved is used with no tool to configure it")
	}
}

// This one changes the machine it runs on, so it runs only where it is asked to:
// as root in a throwaway container with a tunnel device to make.
//
// It puts the device, the routes and the rules in place as the helper does, asks
// the kernel where each kind of connection would go, and checks that everything is
// gone again afterwards.
func TestLinuxSystemOnThisMachine(t *testing.T) {
	if os.Getenv("PHASE_TUNNEL_LINUX_TEST") == "" {
		t.Skip("set PHASE_TUNNEL_LINUX_TEST=1 in a throwaway container to run this")
	}
	if os.Geteuid() != 0 {
		t.Fatal("this needs root")
	}
	snapshot := func() string {
		var out []string
		for _, family := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
			rules, _ := netlink.RuleList(family)
			for _, rule := range rules {
				out = append(out, rule.String())
			}
			routes, _ := netlink.RouteListFiltered(family, &netlink.Route{Table: 0}, netlink.RT_FILTER_TABLE)
			for _, route := range routes {
				out = append(out, route.String())
			}
		}
		links, _ := netlink.LinkList()
		for _, link := range links {
			out = append(out, "link "+link.Attrs().Name)
		}
		return strings.Join(out, "\n")
	}
	leaves := func(destination string, options *netlink.RouteGetOptions) string {
		t.Helper()
		routes, err := netlink.RouteGetWithOptions(net.ParseIP(destination), options)
		if err != nil || len(routes) == 0 {
			t.Fatalf("no route to %s: %v", destination, err)
		}
		link, err := netlink.LinkByIndex(routes[0].LinkIndex)
		if err != nil {
			t.Fatal(err)
		}
		return link.Attrs().Name
	}
	before := snapshot()
	physical, _ := tunnel.DefaultRouteInterface()
	if physical == "" || physical == DeviceName {
		t.Fatalf("the way out of this machine is %q", physical)
	}
	var physicalAddress net.IP
	if link, err := netlink.LinkByName(physical); err == nil {
		if addresses, _ := netlink.AddrList(link, netlink.FAMILY_V4); len(addresses) > 0 {
			physicalAddress = addresses[0].IP
		}
	}

	system := Linux{}
	if err := system.CheckRange(); err != nil {
		t.Fatal(err)
	}
	device, name, err := system.CreateDevice(tunnel.MTU)
	if err != nil {
		t.Fatal(err)
	}
	closed := false
	defer func() {
		if !closed {
			device.Close()
		}
	}()
	if err := system.Configure(name); err != nil {
		t.Fatal(err)
	}
	if got := leaves(tunnel.DNSAddress.String(), nil); got != name {
		t.Fatalf("the tunnel's own range leaves by %s", got)
	}
	if got := leaves("1.1.1.1", nil); got != physical {
		t.Fatalf("before capturing, 1.1.1.1 leaves by %s", got)
	}

	added, err := system.AddRoutes(name, tunnel.FullRoutes)
	if err != nil || len(added) != len(tunnel.FullRoutes) {
		t.Fatalf("added %v: %v", added, err)
	}
	for what, check := range map[string]struct {
		destination string
		options     *netlink.RouteGetOptions
		want        string
	}{
		"a new connection":                         {"1.1.1.1", nil, name},
		"a new connection, the other half":         {"203.0.113.9", nil, name},
		"a connection with the tunnel's address":   {"1.1.1.1", &netlink.RouteGetOptions{SrcAddr: tunnel.LocalAddress.AsSlice()}, name},
		"a connection that was open before":        {"1.1.1.1", &netlink.RouteGetOptions{SrcAddr: physicalAddress}, physical},
		"a lookup that asks what it would be like": {"1.1.1.1", &netlink.RouteGetOptions{Mark: tunnel.RouteMark}, physical},
		"a socket pinned to the way out":           {"1.1.1.1", &netlink.RouteGetOptions{Oif: physical}, physical},
	} {
		if got := leaves(check.destination, check.options); got != check.want {
			t.Errorf("%s leaves by %s, not %s", what, got, check.want)
		}
	}
	if again, _ := tunnel.DefaultRouteInterface(); again != physical {
		t.Errorf("while capturing, the way out is said to be %q", again)
	}

	// A rule that someone removed is put back, and the capture holds.
	rules, _ := netlink.RuleList(netlink.FAMILY_V4)
	for _, rule := range rules {
		if rule.Priority == rulePriority+5 {
			found := rule
			found.Family = netlink.FAMILY_V4
			if err := netlink.RuleDel(&found); err != nil {
				t.Fatal(err)
			}
		}
	}
	if got := leaves("1.1.1.1", nil); got != physical {
		t.Fatalf("with its rule gone, a new connection still leaves by %s", got)
	}
	if err := system.Maintain(); err != nil {
		t.Fatalf("the rule wasn't put back: %v", err)
	}
	if got := leaves("1.1.1.1", nil); got != name {
		t.Fatalf("after the rule was put back, a new connection leaves by %s", got)
	}
	// Routes that are gone can't be put back by guessing: the helper is told.
	link, _ := netlink.LinkByName(name)
	for _, prefix := range tableRoutes(link.Attrs().Index) {
		if err := netlink.RouteDel(captureRoute(link.Attrs().Index, prefix)); err != nil {
			t.Fatalf("remove %s from Phase's table: %v", prefix, err)
		}
	}
	if err := system.Maintain(); err == nil {
		t.Fatal("with Phase's routes gone, the capture was said to hold")
	}

	if left := system.RemoveRoutes(name, added); len(left) != 0 {
		t.Fatalf("routes left: %v", left)
	}
	if got := leaves("1.1.1.1", nil); got != physical {
		t.Fatalf("after stepping aside, 1.1.1.1 leaves by %s", got)
	}
	if held := append(listedRules(netlink.FAMILY_V4), listedRules(netlink.FAMILY_V6)...); len(held) != 0 {
		t.Fatalf("rules left: %v", held)
	}
	closed = true
	if err := device.Close(); err != nil {
		t.Fatal(err)
	}
	if after := snapshot(); after != before {
		t.Fatalf("the machine isn't as it was.\nbefore:\n%s\nafter:\n%s", before, after)
	}
}
