//go:build linux

package tunnel

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// The engine asks the network's own servers, never the tunnel's resolver and never
// systemd-resolved's stub, which would only send the question back to it.
func TestTheEnginesServersAreTheNetworksOwn(t *testing.T) {
	directory := t.TempDir()
	plain, uplink := filepath.Join(directory, "resolv.conf"), filepath.Join(directory, "uplink.conf")
	restorePlain, restoreUplink, restoreTools := resolvConfPath, resolvedUplinkPath, resolvectlPaths
	resolvConfPath, resolvedUplinkPath, resolvectlPaths = plain, uplink, []string{filepath.Join(directory, "none")}
	t.Cleanup(func() {
		resolvConfPath, resolvedUplinkPath, resolvectlPaths = restorePlain, restoreUplink, restoreTools
	})
	write := func(path, content string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(uplink, "nameserver 192.0.2.1\nnameserver "+DNSAddress.String()+"\nnameserver 127.0.0.53\n")
	for name, c := range map[string]struct {
		content string
		want    []string
	}{
		"a plain file":                     {"nameserver 192.0.2.53\nnameserver 192.0.2.54\n", []string{"192.0.2.53", "192.0.2.54"}},
		"with the tunnel's resolver first": {"# phase-tunnel begin\nnameserver " + DNSAddress.String() + "\n# phase-tunnel end\nnameserver 192.0.2.53\n", []string{"192.0.2.53"}},
		"with the others set aside":        {"# phase-tunnel begin\nnameserver " + DNSAddress.String() + "\n# phase-tunnel end\n# phase-tunnel was: nameserver 192.0.2.53\n# phase-tunnel end-was\n", []string{"192.0.2.53"}},
		"systemd-resolved's stub":          {"nameserver 127.0.0.53\noptions edns0\n", []string{"192.0.2.1"}},
		"no servers at all":                {"search example.com\n", nil},
	} {
		write(plain, c.content)
		if servers, _ := upstreamResolvers(); !reflect.DeepEqual(servers, c.want) {
			t.Errorf("%s: %v", name, servers)
		}
	}
}

// What systemd-resolved sends to one link's servers is asked of those servers, and
// the tunnel's own link is never one of them.
func TestResolvedLinksAreReadByDomain(t *testing.T) {
	dns := "Global:\nLink 2 (eth0): 192.0.2.1 2001:db8::1\nLink 3 (phase0): " + DNSAddress.String() + "\nLink 5 (tailscale0): 100.100.100.100\nLink 6 (wg0): 10.9.0.1#dns.example\n"
	domains := "Global:\nLink 2 (eth0): lan\nLink 3 (phase0): ~api.example.com\nLink 5 (tailscale0): Tail1234.ts.net ~0.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa\nLink 6 (wg0): ~corp.example ~.\n"
	got := parseResolvedLinks(dns, domains)
	want := map[string][]string{
		"lan":                              {"192.0.2.1", "2001:db8::1"},
		"tail1234.ts.net":                  {"100.100.100.100"},
		"0.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa": {"100.100.100.100"},
		"corp.example":                     {"10.9.0.1"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%v", got)
	}
}
