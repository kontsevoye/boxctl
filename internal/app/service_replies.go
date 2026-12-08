package app

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"strconv"
	"strings"
)

// Linux procfs prints each address as one or four native-endian 32-bit words.
func procTCPEndpoint(value string) (netip.AddrPort, error) {
	host, portText, ok := strings.Cut(value, ":")
	if !ok || (len(host) != 8 && len(host) != 32) {
		return netip.AddrPort{}, errors.New("invalid kernel TCP endpoint")
	}
	var raw [16]byte
	for n := 0; n < len(host); n += 8 {
		word, err := strconv.ParseUint(host[n:n+8], 16, 32)
		if err != nil {
			return netip.AddrPort{}, err
		}
		binary.NativeEndian.PutUint32(raw[n/2:], uint32(word))
	}
	ip, _ := netip.AddrFromSlice(raw[:len(host)/2])
	port, err := strconv.ParseUint(portText, 16, 16)
	return netip.AddrPortFrom(ip, uint16(port)), err
}

// Seed already-established local services when the observer is first installed.
// Use the complete peer tuple, and require a matching local listener and UID.
// Subsequent active SYNs invalidate any tuple subsequently reused by a client.
func existingServiceReplies(procNet fs.FS) (string, error) {
	type socket struct {
		local netip.AddrPort
		uid   string
	}
	type connection struct {
		socket
		peer netip.AddrPort
	}
	listeners := make(map[socket]bool)
	var established []connection
	for _, name := range []string{"tcp", "tcp6"} {
		file, err := procNet.Open(name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		scanner := bufio.NewScanner(file)
		for scanner.Scan() {
			fields := strings.Fields(scanner.Text())
			if len(fields) < 8 || (fields[3] != "0A" && fields[3] != "01") {
				continue
			}
			local, err := procTCPEndpoint(fields[1])
			if err != nil {
				_ = file.Close()
				return "", err
			}
			s := socket{local, fields[7]}
			if fields[3] == "0A" {
				listeners[s] = true
				continue
			}
			peer, err := procTCPEndpoint(fields[2])
			if err != nil {
				_ = file.Close()
				return "", err
			}
			established = append(established, connection{s, peer})
		}
		if err := errors.Join(scanner.Err(), file.Close()); err != nil {
			return "", err
		}
	}
	var rules strings.Builder
	for _, c := range established {
		anyIP := netip.IPv4Unspecified()
		if c.local.Addr().Is6() {
			anyIP = netip.IPv6Unspecified()
		}
		if !listeners[c.socket] && !listeners[socket{netip.AddrPortFrom(anyIP, c.local.Port()), c.uid}] {
			continue
		}
		local, peer := c.local.Addr().Unmap(), c.peer.Addr().Unmap()
		// Loopback replies are already exempt.
		if peer.IsLoopback() {
			continue
		}
		family := "6"
		if local.Is4() {
			family = "4"
		}
		fmt.Fprintf(&rules, "add element inet %s boxctl_guard_admin%s { %s . %d . %s . %d }\n", serviceRepliesTable, family, local, c.local.Port(), peer, c.peer.Port())
	}
	return rules.String(), nil
}
