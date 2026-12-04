//go:build linux

package tunnel

import (
	"context"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

var (
	// A server the helper set aside, so that the tunnel's is the only one programs
	// ask, is still one of the network's own: it is kept in a comment the helper
	// marks, and read from there.
	nameserverLine = regexp.MustCompile(`(?m)^[ \t]*(?:# phase-tunnel was: )?[ \t]*nameserver[ \t]+(\S+)`)
	// How resolvectl lists what each link has: "Link 2 (eth0): 192.0.2.53 192.0.2.54".
	linkLine = regexp.MustCompile(`(?m)^Link \d+ \(([^)]+)\):[ \t]*(.*)$`)
)

// Where the machine's DNS servers are written, and the tool that says which
// domains systemd-resolved sends where. Tests replace them.
var (
	resolvConfPath     = "/etc/resolv.conf"
	resolvedUplinkPath = "/run/systemd/resolve/resolv.conf"
	resolvectlPaths    = []string{"/usr/bin/resolvectl", "/bin/resolvectl"}
	// tunnelLink is the device the helper sets its own resolver on.
	tunnelLink = "phase0"
)

// upstreamResolvers reads the network's own DNS servers, and the ones kept for one
// domain each.
//
// The tunnel's resolver is never one of them: asking it would be the engine asking
// itself. Nor is systemd-resolved's stub, where that is what programs ask: the stub
// sends a name under a captured domain to the tunnel's resolver, which is the same
// circle. On such a machine the servers come from the file resolved writes them
// to, and the domains from resolved itself.
func upstreamResolvers() (servers []string, scoped map[string][]string) {
	servers = readNameservers(resolvConfPath)
	if len(servers) == 0 || !onlyStubs(servers) {
		return servers, nil
	}
	var real []string
	for _, server := range readNameservers(resolvedUplinkPath) {
		if !isStub(server) {
			real = append(real, server)
		}
	}
	return real, resolvedDomains()
}

// readNameservers lists the servers a resolver file names, without the tunnel's.
func readNameservers(path string) []string {
	content, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var servers []string
	for _, match := range nameserverLine.FindAllStringSubmatch(string(content), -1) {
		if match[1] != DNSAddress.String() {
			servers = append(servers, match[1])
		}
	}
	return servers
}

func isStub(server string) bool { return server == "127.0.0.53" || server == "127.0.0.54" }

func onlyStubs(servers []string) bool {
	for _, server := range servers {
		if !isStub(server) {
			return false
		}
	}
	return true
}

// resolvedDomains asks systemd-resolved which domains it sends to which link's
// servers, as another VPN's split DNS sets up. The tunnel's own link is left out.
func resolvedDomains() map[string][]string {
	tool := ""
	for _, path := range resolvectlPaths {
		if info, err := os.Stat(path); err == nil && !info.IsDir() {
			tool = path
			break
		}
	}
	if tool == "" {
		return nil
	}
	ask := func(what string) string {
		// Lookups wait on this, so it is never waited on for long.
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		output, err := exec.CommandContext(ctx, tool, what).Output()
		if err != nil {
			return ""
		}
		return string(output)
	}
	return parseResolvedLinks(ask("dns"), ask("domain"))
}

// parseResolvedLinks reads what resolvectl dns and resolvectl domain print, and
// returns each link's servers by the domains that link is asked about. A domain
// written with a tilde is one the link is asked about and no more; the bare "~."
// means everything, which is no domain of its own.
func parseResolvedLinks(dns, domains string) map[string][]string {
	servers := map[string][]string{}
	for _, match := range linkLine.FindAllStringSubmatch(dns, -1) {
		for _, field := range strings.Fields(match[2]) {
			// A server may be written with its port, or with a name after a #.
			address, _, _ := strings.Cut(field, "#")
			if addr, err := netip.ParseAddr(address); err == nil && addr != DNSAddress {
				servers[match[1]] = append(servers[match[1]], addr.String())
			}
		}
	}
	scoped := map[string][]string{}
	for _, match := range linkLine.FindAllStringSubmatch(domains, -1) {
		link := match[1]
		if link == tunnelLink || len(servers[link]) == 0 {
			continue
		}
		for _, field := range strings.Fields(match[2]) {
			domain := strings.Trim(strings.ToLower(strings.TrimPrefix(field, "~")), ".")
			if domain != "" && scoped[domain] == nil {
				scoped[domain] = servers[link]
			}
		}
	}
	return scoped
}
