package openwrt

import (
	"encoding/binary"
	"fmt"
	"syscall"
)

// FlushConntrack requests an unfiltered IPCTNL_MSG_CT_DELETE with AF_UNSPEC.
// A successful send is insufficient: wait for the kernel's NLMSG_ERROR ACK.
func FlushConntrack() error {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_NETFILTER)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &syscall.Timeval{Sec: 5}); err != nil {
		return err
	}
	const sequence = 1 // dedicated socket, one request
	var request [syscall.NLMSG_HDRLEN + 4]byte
	order := binary.NativeEndian
	order.PutUint32(request[:4], uint32(len(request)))
	order.PutUint16(request[4:6], 1<<8|2) // NFNL_SUBSYS_CTNETLINK, IPCTNL_MSG_CT_DELETE
	order.PutUint16(request[6:8], syscall.NLM_F_REQUEST|syscall.NLM_F_ACK)
	order.PutUint32(request[8:12], sequence)
	// Zeroed nfgenmsg: AF_UNSPEC, NFNETLINK_V0, no resource filter.
	if err := syscall.Sendto(fd, request[:], 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return err
	}
	var reply [4096]byte
	n, from, err := syscall.Recvfrom(fd, reply[:], 0)
	if err != nil {
		return err
	}
	peer, ok := from.(*syscall.SockaddrNetlink)
	length := int64(order.Uint32(reply[:4]))
	if !ok || peer.Pid != 0 || n < syscall.NLMSG_HDRLEN+4 || length < syscall.NLMSG_HDRLEN+4 || length > int64(n) || order.Uint16(reply[4:6]) != syscall.NLMSG_ERROR || order.Uint32(reply[8:12]) != sequence {
		return fmt.Errorf("invalid conntrack netlink acknowledgement")
	}
	// NLMSG_ERROR carries a native-endian, negative Linux errno.
	if errno := 0 - order.Uint32(reply[16:20]); errno != 0 {
		if errno > 4095 {
			return fmt.Errorf("invalid conntrack netlink errno")
		}
		return syscall.Errno(errno)
	}
	return nil
}
