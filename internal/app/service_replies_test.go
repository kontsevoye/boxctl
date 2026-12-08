package app

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSeedPassiveSocketsExcludesRouterClients(t *testing.T) {
	procAddr := func(ip string, port uint16) string {
		address := netip.MustParseAddr(ip).AsSlice()
		var value strings.Builder
		for n := 0; n < len(address); n += 4 {
			fmt.Fprintf(&value, "%08X", binary.NativeEndian.Uint32(address[n:n+4]))
		}
		return fmt.Sprintf("%s:%04X", value.String(), port)
	}
	line := func(local string, port uint16, peer string, remote uint16, state, uid string) string {
		return fmt.Sprintf("0: %s %s %s 0 0 0 %s\n", procAddr(local, port), procAddr(peer, remote), state, uid)
	}
	dir := t.TempDir()
	data := line("192.0.2.1", 9091, "0.0.0.0", 0, "0A", "1") +
		line("192.0.2.1", 9091, "192.0.2.4", 51829, "01", "1") +
		line("192.0.2.1", 9091, "192.0.2.5", 18897, "01", "2") +
		line("192.0.2.2", 9091, "192.0.2.6", 123, "01", "1") +
		line("192.0.2.1", 53451, "192.0.2.7", 443, "01", "1")
	if err := os.WriteFile(filepath.Join(dir, "tcp"), []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	data = line("::", 22, "::", 0, "0A", "0") + line("fd00::1", 22, "fd00::2", 54321, "01", "0") +
		line("::ffff:192.0.2.1", 22, "::ffff:192.0.2.2", 54321, "01", "0")
	if err := os.WriteFile(filepath.Join(dir, "tcp6"), []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	rules, err := existingServiceReplies(os.DirFS(dir))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(rules, "\n") != 3 || !strings.Contains(rules, "admin6 { fd00::1 . 22 . fd00::2 . 54321 }") ||
		!strings.Contains(rules, "admin4 { 192.0.2.1 . 22 . 192.0.2.2 . 54321 }") ||
		!strings.Contains(rules, "admin4 { 192.0.2.1 . 9091 . 192.0.2.4 . 51829 }") {
		t.Fatalf("unexpected passive tuples: %s", rules)
	}
}
