//go:build linux

package helper

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/phasehq/cli/internal/tunnel"
)

// Linux re-routes every packet it sends, so capture routes can't go in the main
// table the way they do on a Mac: a connection that was open before would be sent
// into the tunnel half way through, and so would the replies to a connection that
// came in from outside the local network, such as the SSH session phase up was
// typed in. The routes go in a table of Phase's own instead, and a few rules send
// only the right lookups to it:
//
//   - a socket with no source address yet, which is a new outgoing connection. It
//     is given the tunnel's address, unless the main table has a route for its
//     destination that is more specific than a default route: the local network,
//     a container bridge and another VPN's range keep their own routes;
//   - a socket that already has the tunnel's address, which is one of those
//     connections later on.
//
// A socket with any other source address is one that was open before, or an
// answer to a connection that came in, and no rule here matches it. Nor does one
// that is pinned to an interface, which is how the engine's own traffic leaves:
// the table's routes all go by the tunnel's device. What this machine forwards
// for a container isn't matched either, since no program here could be found
// behind it.
const (
	// DeviceName is the tunnel's device.
	DeviceName = "phase0"
	// captureTable holds the capture routes, and nothing else.
	captureTable = 0x7068
	// The rules sit between rulePriority and rulePriority+ruleSpan: after other
	// VPNs that keep rules of their own for their ranges, as Tailscale does, and
	// before the main table.
	rulePriority = 32700
	ruleSpan     = 9
)

// Linux is the Linux system.
type Linux struct{}

// Default is this machine's system.
func Default() System { return Linux{} }

// linuxState is what Linux remembers between calls: the helper has one device.
var linuxState struct {
	sync.Mutex
	// ipv6 says the device has an IPv6 address, so IPv6 is captured too.
	ipv6 bool
	// resolvers is how DNS entries were put in place, to take them out the same way.
	resolvers resolverMode
	domains   []string
}

func ipv6Disabled() bool {
	content, err := os.ReadFile("/proc/sys/net/ipv6/conf/all/disable_ipv6")
	return err != nil || strings.TrimSpace(string(content)) != "0"
}

// CheckRange refuses when a route in the main table uses one of the ranges Phase
// uses for itself, by a device that isn't the tunnel's, or when something else
// holds the rule priorities or the table Phase uses.
func (Linux) CheckRange() error {
	for _, family := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		routes, err := netlink.RouteListFiltered(family, &netlink.Route{Table: unix.RT_TABLE_MAIN}, netlink.RT_FILTER_TABLE)
		if err != nil {
			continue
		}
		for _, route := range routes {
			prefix, ok := routePrefix(route.Dst, family)
			if !ok || prefix.Bits() == 0 {
				continue
			}
			if link, err := netlink.LinkByIndex(route.LinkIndex); err == nil && link.Attrs().Name == DeviceName {
				continue
			}
			for _, own := range ownRanges {
				if prefix.Addr().Is4() == own.used.Addr().Is4() && prefix.Bits() >= own.block.Bits() && prefix.Overlaps(own.used) {
					return fmt.Errorf("%s, which Phase uses, is already routed (%s): another VPN or container network is using it", own.used, prefix)
				}
			}
		}
	}
	if foreign := foreignRules(); len(foreign) > 0 {
		return fmt.Errorf("the routing rule priorities Phase uses (%d to %d) are taken by something else: %s", rulePriority, rulePriority+ruleSpan, strings.Join(foreign, "; "))
	}
	return nil
}

// routePrefix reads a route's destination. A route with none is a default route.
func routePrefix(dst *net.IPNet, family int) (netip.Prefix, bool) {
	if dst == nil {
		if family == netlink.FAMILY_V6 {
			return netip.MustParsePrefix("::/0"), true
		}
		return netip.MustParsePrefix("0.0.0.0/0"), true
	}
	addr, ok := netip.AddrFromSlice(dst.IP)
	if !ok {
		return netip.Prefix{}, false
	}
	ones, _ := dst.Mask.Size()
	prefix, err := addr.Unmap().Prefix(ones)
	return prefix, err == nil
}

func (Linux) CreateDevice(mtu int) (tun.Device, string, error) {
	device, err := tun.CreateTUN(DeviceName, mtu)
	if err != nil {
		return nil, "", err
	}
	name, err := device.Name()
	if err != nil {
		_ = device.Close()
		return nil, "", err
	}
	return device, name, nil
}

// Configure gives the device its addresses, brings it up, and routes the tunnel's
// own range to it. Rules and a table left by a helper that was killed are cleared
// first: their device went with that helper, and so did the table's routes.
func (Linux) Configure(device string) error {
	link, err := netlink.LinkByName(device)
	if err != nil {
		return fmt.Errorf("find %s: %w", device, err)
	}
	clearRules()
	local := &netlink.Addr{IPNet: &net.IPNet{IP: tunnel.LocalAddress.AsSlice(), Mask: net.CIDRMask(32, 32)}}
	if err := netlink.AddrReplace(link, local); err != nil {
		return fmt.Errorf("give %s its address: %w", device, err)
	}
	ipv6 := false
	if !ipv6Disabled() {
		local6 := &netlink.Addr{IPNet: &net.IPNet{IP: tunnel.LocalAddress6.AsSlice(), Mask: net.CIDRMask(128, 128)}, Flags: unix.IFA_F_NODAD}
		// A machine can have IPv6 on in general and off for new devices. Then there
		// is no IPv6 source for a program to use, and IPv6 is left as it is.
		ipv6 = netlink.AddrReplace(link, local6) == nil
	}
	linuxState.Lock()
	linuxState.ipv6 = ipv6
	linuxState.Unlock()
	if err := netlink.LinkSetUp(link); err != nil {
		return fmt.Errorf("bring %s up: %w", device, err)
	}
	own := &netlink.Route{LinkIndex: link.Attrs().Index, Dst: prefixNet(tunnel.TunnelPrefix), Scope: netlink.SCOPE_LINK}
	if err := netlink.RouteReplace(own); err != nil {
		return fmt.Errorf("route %s to %s: %w", tunnel.TunnelPrefix, device, err)
	}
	return nil
}

func prefixNet(prefix netip.Prefix) *net.IPNet {
	return &net.IPNet{IP: prefix.Addr().AsSlice(), Mask: net.CIDRMask(prefix.Bits(), prefix.Addr().BitLen())}
}

func mustNet(text string) *net.IPNet { return prefixNet(netip.MustParsePrefix(text)) }

// phaseRules are the rules of one family, in order. See the top of this file.
func phaseRules(family int) []*netlink.Rule {
	mask := uint32(tunnel.RouteMarkMask)
	rule := func(offset int, change func(*netlink.Rule)) *netlink.Rule {
		made := netlink.NewRule()
		made.Family, made.Priority = family, rulePriority+offset
		change(made)
		return made
	}
	end := rulePriority + ruleSpan
	// A lookup that carries Phase's mark asks where traffic would go without Phase.
	rules := []*netlink.Rule{rule(0, func(r *netlink.Rule) { r.Mark, r.Mask, r.Goto = tunnel.RouteMark, &mask, end })}
	toMain := func(r *netlink.Rule) {
		// A default route, or a pair that stands in for one as another VPN's may,
		// claims nothing in particular.
		r.IifName, r.Table, r.SuppressPrefixlen = "lo", unix.RT_TABLE_MAIN, 1
	}
	toTunnel := func(r *netlink.Rule) { r.IifName, r.Table = "lo", captureTable }
	if family == netlink.FAMILY_V4 {
		// An IPv4 lookup with no source yet has the source 0.0.0.0, and matches it.
		none := mustNet("0.0.0.0/32")
		rules = append(rules,
			rule(1, func(r *netlink.Rule) { toTunnel(r); r.Src = prefixNet(tunnel.TunnelPrefix) }),
			rule(4, func(r *netlink.Rule) { toMain(r); r.Src = none }),
			rule(5, func(r *netlink.Rule) { toTunnel(r); r.Src = none }),
		)
	} else {
		// An IPv6 lookup with no source yet matches no rule that names a source. So
		// every source that is there is sent past the rules for one that isn't.
		rules = append(rules,
			rule(1, func(r *netlink.Rule) { toTunnel(r); r.Src = prefixNet(netip.PrefixFrom(tunnel.LocalAddress6, 128)) }),
			rule(2, func(r *netlink.Rule) { r.Src, r.Goto = mustNet("::/1"), end }),
			rule(3, func(r *netlink.Rule) { r.Src, r.Goto = mustNet("8000::/1"), end }),
			rule(4, toMain),
			rule(5, toTunnel),
		)
	}
	return append(rules, rule(ruleSpan, func(r *netlink.Rule) { r.Type = nl.FR_ACT_NOP }))
}

// sameRule reports whether a rule the kernel lists is one of Phase's own.
func sameRule(listed netlink.Rule, own *netlink.Rule) bool {
	if listed.Priority != own.Priority || listed.IifName != own.IifName || listed.Invert != own.Invert {
		return false
	}
	switch {
	case own.Type == nl.FR_ACT_NOP:
		// A listed rule doesn't say what kind it is. One that looks nothing up,
		// jumps nowhere and matches everything is the rule that does nothing.
		return listed.Table == 0 && listed.Goto < 0 && listed.Src == nil && listed.Dst == nil && listed.Mark == 0
	case own.Goto >= 0:
		if listed.Goto != own.Goto {
			return false
		}
	default:
		if listed.Table != own.Table || listed.SuppressPrefixlen != own.SuppressPrefixlen {
			return false
		}
	}
	if (own.Src == nil) != (listed.Src == nil) || (own.Src != nil && own.Src.String() != listed.Src.String()) {
		return false
	}
	ownMask, listedMask := uint32(0), uint32(0)
	if own.Mask != nil {
		ownMask = *own.Mask
	}
	if listed.Mask != nil {
		listedMask = *listed.Mask
	}
	return listed.Mark == own.Mark && (own.Mark == 0 || ownMask == listedMask)
}

// listedRules lists the rules of one family that sit at Phase's priorities.
func listedRules(family int) []netlink.Rule {
	all, err := netlink.RuleList(family)
	if err != nil {
		return nil
	}
	var held []netlink.Rule
	for _, rule := range all {
		if rule.Priority >= rulePriority && rule.Priority <= rulePriority+ruleSpan {
			held = append(held, rule)
		}
	}
	return held
}

// foreignRules describes the rules at Phase's priorities that aren't Phase's.
func foreignRules() []string {
	var foreign []string
	for _, family := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		own := phaseRules(family)
	listed:
		for _, rule := range listedRules(family) {
			for _, candidate := range own {
				if sameRule(rule, candidate) {
					continue listed
				}
			}
			foreign = append(foreign, rule.String())
		}
	}
	return foreign
}

// clearRules removes Phase's rules, and only those: a rule at one of its priorities
// that isn't one of its own is left alone. It returns whether any is still there.
func clearRules() (left bool) {
	for _, family := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		own := phaseRules(family)
		for _, rule := range listedRules(family) {
			for _, candidate := range own {
				if sameRule(rule, candidate) {
					found := rule
					found.Family = family
					if err := netlink.RuleDel(&found); err != nil && !errors.Is(err, unix.ENOENT) {
						left = true
					}
					break
				}
			}
		}
	}
	return left
}

// addRules puts Phase's rules in place for one family, the last first: a rule that
// jumps is only followed once the rule it jumps to is there.
func addRules(family int) error {
	rules := phaseRules(family)
	for index := len(rules) - 1; index >= 0; index-- {
		if err := netlink.RuleAdd(rules[index]); err != nil && !errors.Is(err, unix.EEXIST) {
			return fmt.Errorf("add the routing rule at priority %d: %w", rules[index].Priority, err)
		}
	}
	return nil
}

// AddRoutes puts the capture routes in Phase's table and the rules in front of
// it, and then asks the kernel where a new connection would go. When that isn't
// the tunnel, another program's rules come first and take everything, as a VPN
// that carries all traffic does: nothing would be captured, so nothing is left in
// place and the reason is given.
func (l Linux) AddRoutes(device string, prefixes []string) (added []string, err error) {
	link, err := netlink.LinkByName(device)
	if err != nil {
		return nil, err
	}
	if foreign := foreignRules(); len(foreign) > 0 {
		return nil, fmt.Errorf("the routing rule priorities Phase uses are taken by something else (%s), and were left alone", strings.Join(foreign, "; "))
	}
	linuxState.Lock()
	ipv6 := linuxState.ipv6
	linuxState.Unlock()
	undo := func(cause error) ([]string, error) {
		left := l.RemoveRoutes(device, added)
		return left, cause
	}
	var wanted []netip.Prefix
	for _, text := range prefixes {
		prefix, err := netip.ParsePrefix(text)
		if err != nil {
			return undo(fmt.Errorf("route %q is malformed", text))
		}
		if prefix.Addr().Is6() && !ipv6 {
			// Nothing on this machine speaks IPv6 to anywhere, so there is nothing
			// of it to capture, and nothing to give back.
			added = append(added, text)
			continue
		}
		if err := netlink.RouteReplace(captureRoute(link.Attrs().Index, prefix)); err != nil {
			return undo(fmt.Errorf("add the route for %s: %w", prefix, err))
		}
		added = append(added, text)
		wanted = append(wanted, prefix)
	}
	if err := addRules(netlink.FAMILY_V4); err != nil {
		return undo(err)
	}
	if ipv6 {
		if err := addRules(netlink.FAMILY_V6); err != nil {
			return undo(err)
		}
	}
	if err := captured(link.Attrs().Index, wanted); err != nil {
		return undo(err)
	}
	return added, nil
}

// probeAddresses are destinations no network routes specially.
var probeAddresses = []netip.Addr{
	netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("192.0.2.1"),
	netip.MustParseAddr("198.51.100.1"), netip.MustParseAddr("203.0.113.1"),
	netip.MustParseAddr("2606:4700:4700::1111"), netip.MustParseAddr("2001:db8::1"),
}

// captured asks the kernel where a new connection to somewhere inside each
// capture route would go, and is an error when one of them wouldn't go by the
// tunnel's device.
func captured(index int, prefixes []netip.Prefix) error {
	for _, prefix := range prefixes {
		target := prefix.Addr().Next()
		for _, probe := range probeAddresses {
			if prefix.Contains(probe) {
				target = probe
				break
			}
		}
		routes, err := netlink.RouteGet(target.AsSlice())
		if err != nil || len(routes) == 0 {
			return fmt.Errorf("the kernel has no route to %s with Phase's routes in place: %v", target, err)
		}
		if routes[0].LinkIndex != index {
			name := fmt.Sprintf("index %d", routes[0].LinkIndex)
			if link, err := netlink.LinkByIndex(routes[0].LinkIndex); err == nil {
				name = link.Attrs().Name
			}
			return fmt.Errorf("new connections to %s would still go by %s: something else's routing rules or routes come before Phase's, such as a VPN that carries everything", prefix, name)
		}
	}
	return nil
}

// RemoveRoutes takes the rules out, and the routes out of Phase's table. It
// returns the routes that are still there: with a rule left too, they still send
// what they cover into the tunnel.
func (Linux) RemoveRoutes(device string, prefixes []string) (left []string) {
	rulesLeft := clearRules()
	link, err := netlink.LinkByName(device)
	if err != nil {
		// The device has gone, and its routes went with it.
		return nil
	}
	for _, text := range prefixes {
		prefix, err := netip.ParsePrefix(text)
		if err != nil {
			continue
		}
		err = netlink.RouteDel(captureRoute(link.Attrs().Index, prefix))
		if err != nil && !errors.Is(err, unix.ESRCH) && !errors.Is(err, unix.ENOENT) {
			left = append(left, text)
		}
	}
	if rulesLeft && len(left) == 0 {
		// The table is empty, so a rule that is still there sends nothing anywhere.
		// It is tried again the next time the helper steps aside or starts.
		return nil
	}
	return left
}

// captureRoute is one route of Phase's table, written the one way it is added and
// removed by: the kernel removes a route only when asked for it as it stands.
func captureRoute(index int, prefix netip.Prefix) *netlink.Route {
	route := &netlink.Route{LinkIndex: index, Dst: prefixNet(prefix), Table: captureTable, Scope: netlink.SCOPE_LINK}
	if prefix.Addr().Is6() {
		route.Scope = netlink.SCOPE_UNIVERSE
	}
	return route
}

// tableRoutes lists the destinations in Phase's table that go by the device at index.
func tableRoutes(index int) []netip.Prefix {
	var prefixes []netip.Prefix
	for _, family := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		routes, err := netlink.RouteListFiltered(family, &netlink.Route{Table: captureTable}, netlink.RT_FILTER_TABLE)
		if err != nil {
			continue
		}
		for _, route := range routes {
			if prefix, ok := routePrefix(route.Dst, family); ok && route.LinkIndex == index && prefix.Bits() > 0 {
				prefixes = append(prefixes, prefix)
			}
		}
	}
	return prefixes
}

// PinPhysical changes nothing here. A socket pinned to an interface finds the
// main table's default route through that interface as it is, because Phase's
// routes are in a table of their own and all go by the tunnel's device.
func (Linux) PinPhysical() (string, func(), error) {
	name, index := tunnel.DefaultRouteInterface()
	if index == 0 {
		return "", func() {}, errors.New("there's no default route")
	}
	return name, func() {}, nil
}
