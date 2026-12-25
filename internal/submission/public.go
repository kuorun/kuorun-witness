package submission

import (
	_ "embed"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"syscall"
)

//go:embed reserved.txt
var ranges string

// reserved are the global unicast ranges that do not belong to the Internet, or
// that reach another address through a translator. There is one in each line.
var reserved = func() (all []netip.Prefix) {
	for line := range strings.Lines(ranges) {
		all = append(all, netip.MustParsePrefix(strings.TrimSpace(line)))
	}
	return all
}()

// OnlyPublic refuses every connection to an address that is not public. It is
// for a list whose names come from others. The check is made on the address that
// a name resolves to, so a name cannot lead into the network of this host.
func (c *Client) OnlyPublic() {
	dialer := &net.Dialer{Control: func(_, address string, _ syscall.RawConn) error {
		to, err := netip.ParseAddrPort(address)
		if err != nil || !public(to.Addr()) {
			return fmt.Errorf("%s is not a public address", address)
		}
		return nil
	}}
	c.transport.DialContext = dialer.DialContext
}

func public(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsGlobalUnicast() && !ip.IsPrivate() && !slices.ContainsFunc(reserved, func(p netip.Prefix) bool { return p.Contains(ip) })
}
