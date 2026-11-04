package util

import "net"

// HostIP returns the canonical IP from an "ip:port" or bare "ip" address, or
// "" if it isn't an IP. Both sides of a comparison need the same form, since
// gorilla's ProxyHeaders leaves r.RemoteAddr without a port.
func HostIP(addr string) string {
	if host, _, err := net.SplitHostPort(addr); err == nil {
		addr = host
	}
	ip := net.ParseIP(addr)
	if ip == nil {
		return ""
	}
	return ip.String()
}
