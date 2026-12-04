//go:build linux

package tunnel

import (
	"errors"
	"net"
	"net/netip"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// RouteMark is carried by a route lookup that asks where traffic would go if Phase
// weren't capturing: the helper's routing rules skip a lookup that has it. Asking
// needs no privileges. Putting the mark on a socket does, so no program of the
// user's can send its traffic around the tunnel with it.
const (
	RouteMark     = 0x7068
	RouteMarkMask = 0xffff
)

// physicalProbes are destinations out on the internet, one of each family. Nothing
// is sent to them: the kernel is only asked which way they lie.
var physicalProbes = []net.IP{net.IPv4(1, 1, 1, 1), net.ParseIP("2606:4700:4700::1111")}

// DefaultRouteInterface is the interface traffic to the internet would leave by if
// Phase weren't capturing. It is never the tunnel's device, and it follows another
// VPN that carries everything, whether that VPN took the default route or put
// rules of its own in front of it.
func DefaultRouteInterface() (string, int) {
	for _, probe := range physicalProbes {
		routes, err := netlink.RouteGetWithOptions(probe, &netlink.RouteGetOptions{Mark: RouteMark})
		if err != nil || len(routes) == 0 || routes[0].LinkIndex == 0 {
			continue
		}
		if iface, err := net.InterfaceByIndex(routes[0].LinkIndex); err == nil && iface.Flags&net.FlagLoopback == 0 {
			return iface.Name, iface.Index
		}
	}
	return "", 0
}

// defaultRouteGateway isn't looked at here: the interface alone says when the way out
// has changed.
func defaultRouteGateway() string { return "" }

// bindSocket pins a socket to an interface, which the helper's rules leave alone.
// From Linux 5.7 that needs no privileges. An older kernel refuses it, and then the
// socket is given the interface's own address as its source: the rules capture only
// a socket with no source yet, or with the tunnel's.
func bindSocket(fd int, ipv6 bool, name string, index int) error {
	err := unix.BindToDevice(fd, name)
	if err == nil || !errors.Is(err, unix.EPERM) {
		return err
	}
	source, found := interfaceSource(index, ipv6)
	if !found {
		return err
	}
	if ipv6 {
		return unix.Bind(fd, &unix.SockaddrInet6{Addr: source.As16()})
	}
	return unix.Bind(fd, &unix.SockaddrInet4{Addr: source.As4()})
}

// interfaceSource picks the address a socket on an interface sends from: one of the
// family asked for, and one that reaches beyond the link.
func interfaceSource(index int, ipv6 bool) (netip.Addr, bool) {
	addresses, err := interfaceAddresses(index)
	if err != nil {
		return netip.Addr{}, false
	}
	for _, addr := range addresses {
		if addr.Is6() == ipv6 && !addr.IsLinkLocalUnicast() && !addr.IsLoopback() && !ownAddress(addr) {
			return addr, true
		}
	}
	return netip.Addr{}, false
}
