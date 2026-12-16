//go:build linux

package helper

import (
	"bytes"
	"context"
	"debug/elf"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/vishvananda/netlink"

	"github.com/phasehq/cli/internal/tunnel"
)

// Linux has no one way to send the DNS for a few domains somewhere else, so there
// are two, and which is used is read from the machine each time:
//
//   - systemd-resolved, where programs ask its stub: the domains are set on the
//     tunnel's link, with the tunnel's resolver as that link's server. It is the
//     twin of macOS's scoped resolver files, and goes when the link is reverted.
//   - a plain /etc/resolv.conf, anywhere else: the tunnel's resolver is put first.
//     It answers for the names Phase captures and passes every other question to
//     the servers that were there. The lines Phase adds are marked, and only those
//     are taken out again.
//
// "First" is enough where programs ask the servers in order, as glibc does. musl,
// the C library of Alpine, asks every server at once and takes whichever answers
// first, so there the other servers are set aside for as long as Phase's is in the
// file: each is kept in a marked comment, which is where the engine reads them
// from and what they are put back from.
type resolverMode int

const (
	resolverNone resolverMode = iota
	resolverLink
	resolverFile
)

// Where things are. Tests replace them.
var (
	resolvConfPath  = "/etc/resolv.conf"
	resolvectlPaths = []string{"/usr/bin/resolvectl", "/bin/resolvectl"}
	resolvedStubs   = []string{"127.0.0.53", "127.0.0.54"}
	// soleResolver says the tunnel's resolver has to be the only one in the file.
	soleResolver = asksEveryServer()
)

// systemPrograms are programs every machine has, the first of which says what C
// library the machine's own programs are built on. Tests replace them.
var systemPrograms = []string{"/bin/sh", "/usr/bin/env", "/bin/ls", "/sbin/init"}

// asksEveryServer reports a machine whose programs are built on musl.
//
// It goes by the loader the machine's own programs ask the kernel for, which is
// written into each of them. What loaders are installed says less: Alpine's
// compatibility package for programs built against glibc puts a loader of glibc's
// name on a machine whose every other program is still musl.
func asksEveryServer() bool { return asksEveryServerBy(systemPrograms, programLoader) }

// asksEveryServerBy is asksEveryServer for these programs. The first that is
// there and names a loader decides. Where none does, nothing says servers are
// asked in order, and Phase's resolver is made the only one: that is right for
// either C library, and costs only that a helper killed outright leaves lookups
// failing where they would otherwise have been slow.
func asksEveryServerBy(programs []string, loader func(string) (string, error)) bool {
	for _, program := range programs {
		named, err := loader(program)
		if err != nil || named == "" {
			// Not there, not readable, or built to need no loader at all.
			continue
		}
		return strings.HasPrefix(filepath.Base(named), "ld-musl")
	}
	return true
}

// programLoader reads the loader a program asks the kernel to start it with, or
// "" when it asks for none.
func programLoader(path string) (string, error) {
	file, err := elf.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	for _, part := range file.Progs {
		if part.Type != elf.PT_INTERP {
			continue
		}
		if part.Filesz == 0 || part.Filesz > 4096 {
			return "", errors.New("the program's loader is malformed")
		}
		named := make([]byte, part.Filesz)
		if _, err := part.ReadAt(named, 0); err != nil {
			return "", err
		}
		return strings.TrimRight(string(named), "\x00"), nil
	}
	return "", nil
}

const (
	resolvBegin   = "# phase-tunnel begin: Phase's resolver is asked first while phase up runs. phase down removes this block."
	resolvCreated = "# phase-tunnel created this file"
	resolvEnd     = "# phase-tunnel end"
	resolvWas     = "# phase-tunnel was: "
	resolvWasEnd  = "# phase-tunnel end-was"
)

var nameserverEntry = regexp.MustCompile(`^\s*nameserver\s+(\S+)`)

func resolvectl() string {
	for _, path := range resolvectlPaths {
		if info, err := os.Stat(path); err == nil && !info.IsDir() {
			return path
		}
	}
	return ""
}

// resolvedInUse reports whether programs on this machine ask systemd-resolved: its
// stub is what /etc/resolv.conf names, and its tool is there to configure it.
func resolvedInUse() bool {
	if resolvectl() == "" {
		return false
	}
	content, err := os.ReadFile(resolvConfPath)
	if err != nil {
		return false
	}
	servers := 0
	for _, line := range strings.Split(string(stripPhaseBlock(content)), "\n") {
		match := nameserverEntry.FindStringSubmatch(line)
		if match == nil {
			continue
		}
		servers++
		stub := false
		for _, known := range resolvedStubs {
			stub = stub || match[1] == known
		}
		if !stub {
			return false
		}
	}
	return servers > 0
}

func runResolvectl(arguments ...string) error {
	tool := resolvectl()
	if tool == "" {
		return errors.New("resolvectl isn't installed")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if output, err := exec.CommandContext(ctx, tool, arguments...).CombinedOutput(); err != nil {
		return fmt.Errorf("resolvectl %s: %w: %s", strings.Join(arguments, " "), err, strings.TrimSpace(string(output)))
	}
	return nil
}

// InstallResolvers sends DNS for exactly these domains to the tunnel, or, with a
// plain /etc/resolv.conf, sends all of it there, which comes to the same answers.
func (Linux) InstallResolvers(domains []string) ([]string, error) {
	var valid []string
	for _, domain := range domains {
		if tunnel.CapturableDomain(domain) {
			valid = append(valid, domain)
		}
	}
	mode := resolverFile
	if resolvedInUse() {
		mode = resolverLink
	}
	linuxState.Lock()
	previous := linuxState.resolvers
	linuxState.Unlock()
	if previous != resolverNone && previous != mode {
		removeResolvers(previous)
	}
	var err error
	if mode == resolverLink {
		err = installLinkResolvers(valid)
	} else {
		err = installFileResolver()
	}
	if err != nil {
		removeResolvers(mode)
		linuxState.Lock()
		linuxState.resolvers, linuxState.domains = resolverNone, nil
		linuxState.Unlock()
		return nil, err
	}
	linuxState.Lock()
	linuxState.resolvers, linuxState.domains = mode, append([]string(nil), valid...)
	linuxState.Unlock()
	return valid, nil
}

func installLinkResolvers(domains []string) error {
	if len(domains) == 0 {
		// Nothing is captured by name, and a link with a server and no domain would
		// be asked about everything.
		_ = runResolvectl("revert", DeviceName)
		return nil
	}
	if err := runResolvectl("dns", DeviceName, tunnel.DNSAddress.String()); err != nil {
		return err
	}
	routing := make([]string, 0, len(domains)+2)
	routing = append(routing, "domain", DeviceName)
	for _, domain := range domains {
		// A routing domain: the name and what is under it are asked of this link,
		// and nothing is added to the names programs search.
		routing = append(routing, "~"+domain)
	}
	if err := runResolvectl(routing...); err != nil {
		return err
	}
	// The tunnel's answers are its own, so they carry no signatures, and its
	// resolver speaks plain DNS. A machine set to demand either would refuse them.
	// None of the three is known to every version, and each failing is no fault.
	_ = runResolvectl("default-route", DeviceName, "false")
	_ = runResolvectl("dnssec", DeviceName, "no")
	_ = runResolvectl("dnsovertls", DeviceName, "no")
	return nil
}

// installFileResolver puts the tunnel's resolver first in /etc/resolv.conf.
func installFileResolver() error {
	content, err := os.ReadFile(resolvConfPath)
	created := errors.Is(err, os.ErrNotExist)
	if err != nil && !created {
		return fmt.Errorf("read %s: %w", resolvConfPath, err)
	}
	return writeInPlace(resolvConfPath, addPhaseBlock(stripPhaseBlock(content), created, soleResolver))
}

// addPhaseBlock writes Phase's block before what is in the file. A resolver that
// takes its servers in turn would ask the tunnel's only now and then, so "rotate"
// is taken out for as long as the block is there, and what the line said is kept.
// With sole, every other server is set aside the same way.
func addPhaseBlock(content []byte, created, sole bool) []byte {
	var out bytes.Buffer
	out.WriteString(resolvBegin + "\n")
	if created {
		out.WriteString(resolvCreated + "\n")
	}
	fmt.Fprintf(&out, "nameserver %s\n%s\n", tunnel.DNSAddress, resolvEnd)
	lines := strings.SplitAfter(string(content), "\n")
	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) > 0 && fields[0] == "options" && containsWord(fields[1:], "rotate") {
			kept := []string{"options"}
			for _, field := range fields[1:] {
				if field != "rotate" {
					kept = append(kept, field)
				}
			}
			out.WriteString(resolvWas + strings.TrimRight(line, "\n") + "\n")
			if len(kept) > 1 {
				out.WriteString(strings.Join(kept, " ") + "\n")
			}
			out.WriteString(resolvWasEnd + "\n")
			continue
		}
		if sole && nameserverEntry.MatchString(line) {
			out.WriteString(resolvWas + strings.TrimRight(line, "\n") + "\n" + resolvWasEnd + "\n")
			continue
		}
		out.WriteString(line)
	}
	return out.Bytes()
}

func containsWord(words []string, word string) bool {
	for _, found := range words {
		if found == word {
			return true
		}
	}
	return false
}

// stripPhaseBlock returns the file without anything Phase added: the block goes,
// and a line Phase rewrote is put back as it was. Everything else is kept byte for
// byte, whoever changed it meanwhile.
func stripPhaseBlock(content []byte) []byte {
	var out bytes.Buffer
	inBlock, inWas := false, false
	for _, line := range strings.SplitAfter(string(content), "\n") {
		trimmed := strings.TrimRight(line, "\n")
		switch {
		case inBlock:
			inBlock = trimmed != resolvEnd
		case inWas:
			inWas = trimmed != resolvWasEnd
		case strings.HasPrefix(trimmed, "# phase-tunnel begin"):
			inBlock = true
		case strings.HasPrefix(trimmed, resolvWas):
			inWas = true
			out.WriteString(strings.TrimPrefix(trimmed, resolvWas) + "\n")
		default:
			out.WriteString(line)
		}
	}
	return out.Bytes()
}

// hasPhaseBlock reports whether Phase's block is in the file, with its resolver.
func hasPhaseBlock(content []byte) bool {
	return bytes.Contains(content, []byte("# phase-tunnel begin")) &&
		bytes.Contains(content, []byte("nameserver "+tunnel.DNSAddress.String()+"\n"))
}

// writeInPlace replaces a file's content without replacing the file: one that is
// a link to another, or mounted into a container on its own, can't be renamed
// over and has to stay the file it is.
func writeInPlace(path string, content []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE, 0o644)
	if err != nil {
		return fmt.Errorf("open %s: %w", path, err)
	}
	defer file.Close()
	if _, err := file.WriteAt(content, 0); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := file.Truncate(int64(len(content))); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

// RemoveResolvers removes only what InstallResolvers put in place, whichever way.
func (Linux) RemoveResolvers() {
	removeResolvers(resolverFile)
	removeResolvers(resolverLink)
	linuxState.Lock()
	linuxState.resolvers, linuxState.domains = resolverNone, nil
	linuxState.Unlock()
}

func removeResolvers(mode resolverMode) {
	switch mode {
	case resolverLink:
		// A link that has gone took its settings with it.
		if _, err := netlink.LinkByName(DeviceName); err == nil && resolvectl() != "" {
			_ = runResolvectl("revert", DeviceName)
		}
	case resolverFile:
		content, err := os.ReadFile(resolvConfPath)
		if err != nil || !bytes.Contains(content, []byte("# phase-tunnel ")) {
			return
		}
		rest := stripPhaseBlock(content)
		if len(bytes.TrimSpace(rest)) == 0 && bytes.Contains(content, []byte(resolvCreated)) {
			_ = os.Remove(resolvConfPath)
			return
		}
		_ = writeInPlace(resolvConfPath, rest)
	}
}

// FlushDNS drops the answers systemd-resolved remembers. A plain resolver file has
// no cache to flush: each program reads it again.
func (Linux) FlushDNS() {
	if resolvectl() != "" {
		if _, err := os.Stat("/run/systemd/resolve"); err == nil {
			_ = runResolvectl("flush-caches")
		}
	}
}

// Maintain looks at what the helper put in place while it captures, and puts back
// what went missing. It is an error when new connections no longer go by the
// tunnel and that can't be put right: the helper then steps aside and says so,
// rather than say it captures while it doesn't.
func (l Linux) Maintain() error {
	linuxState.Lock()
	mode, domains, ipv6 := linuxState.resolvers, append([]string(nil), linuxState.domains...), linuxState.ipv6
	linuxState.Unlock()
	link, err := netlink.LinkByName(DeviceName)
	if err != nil {
		return fmt.Errorf("the tunnel's device has gone: %w", err)
	}
	families := []int{netlink.FAMILY_V4}
	if ipv6 {
		families = append(families, netlink.FAMILY_V6)
	}
	for _, family := range families {
		if len(listedRules(family)) < len(phaseRules(family)) {
			if err := addRules(family); err != nil {
				return fmt.Errorf("Phase's routing rules were removed and couldn't be put back: %w", err)
			}
		}
	}
	routes := tableRoutes(link.Attrs().Index)
	if len(routes) == 0 {
		return errors.New("Phase's routes were removed from its table")
	}
	if err := captured(link.Attrs().Index, routes); err != nil {
		return err
	}
	if mode == resolverFile {
		if content, err := os.ReadFile(resolvConfPath); err != nil || !hasPhaseBlock(content) {
			// Whatever manages the file wrote it again.
			_, _ = l.InstallResolvers(domains)
		}
	}
	return nil
}
