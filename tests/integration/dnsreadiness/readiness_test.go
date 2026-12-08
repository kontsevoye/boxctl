// Package dnsreadiness exercises real cores on loopback inside a disposable Linux network namespace.
package dnsreadiness

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/kontsevoye/boxctl/internal/engine"
)

const (
	dnsAddress = "127.0.0.1:17874"
	probeName  = "boxctl-0123456789abcdef.invalid"
	clockName  = "clock.fixture.test"
)

var fixtureDNS = engine.DNSEndpoint{Enabled: true, Host: "127.0.0.1", Port: 17874}

func requireOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// Fail closed outside the documented container. The test binds UDP port 123.
func isolatedBinary(t *testing.T, name string) string {
	t.Helper()
	if os.Getenv("BOXCTL_DNS_FIXTURE") != "1" {
		t.Skip("requires isolated fixture container")
	}
	ifaces, err := net.Interfaces()
	requireOK(t, err)
	for _, i := range ifaces {
		if i.Flags&net.FlagLoopback == 0 {
			t.Fatal("fixture requires loopback-only networking")
		}
	}
	path := "/" + name
	cmd := exec.Command(path, "version")
	if name == "mihomo" {
		cmd = exec.Command(path, "-v")
	}
	output, err := cmd.Output()
	requireOK(t, err)
	t.Log(strings.SplitN(string(output), "\n", 2)[0])
	return path
}

// Reply NXDOMAIN or SERVFAIL to the original question. Echo any EDNS section.
func startResolver(t *testing.T) (setFailure func(bool), lastTXT *atomic.Value) {
	t.Helper()
	s, err := net.ListenPacket("udp4", "127.0.0.1:17853")
	requireOK(t, err)
	var fail atomic.Bool
	var question atomic.Value
	done := make(chan struct{})
	go func() {
		defer close(done)
		b := make([]byte, 4096)
		for {
			n, addr, err := s.ReadFrom(b)
			if err != nil {
				return
			}
			if n < 17 {
				continue
			}
			// Fixture queries carry one uncompressed question.
			end := bytes.IndexByte(b[12:n], 0) + 12
			if end < 12 || end+5 > n {
				continue
			}
			if b[end+1] == 0 && b[end+2] == 16 {
				question.Store(string(b[12 : end+5]))
			}
			b[2], b[3] = 0x81, 0x83
			if fail.Load() {
				b[3] = 0x82
			}
			_, _ = s.WriteTo(b[:n], addr)
		}
	}()
	t.Cleanup(func() { _ = s.Close(); <-done })
	return fail.Store, &question
}

func startCore(t *testing.T, binary, dir, config string) (stop func(), logs string) {
	t.Helper()
	path := filepath.Join(dir, "config.yaml")
	args := []string{"-d", dir, "-f", path}
	if binary == "/sing-box" {
		path = filepath.Join(dir, "config.json")
		args = []string{"run", "-D", dir, "-c", path}
	}
	requireOK(t, os.WriteFile(path, []byte(config), 0600))
	logs = filepath.Join(dir, "core.log")
	f, err := os.Create(logs)
	requireOK(t, err)
	cmd := exec.Command(binary, args...)
	cmd.Stdout, cmd.Stderr = f, f
	err = cmd.Start()
	_ = f.Close()
	requireOK(t, err)
	stopped := false
	stop = func() {
		t.Helper()
		if stopped {
			return
		}
		stopped = true
		signalErr := cmd.Process.Signal(syscall.SIGTERM)
		if err := cmd.Wait(); err != nil {
			// A recently started core can still have the default SIGTERM disposition.
			status, ok := cmd.ProcessState.Sys().(syscall.WaitStatus)
			if signalErr != nil || !ok || !status.Signaled() || status.Signal() != syscall.SIGTERM {
				output, _ := os.ReadFile(logs)
				t.Errorf("core exit: %v\n%s", err, output)
			}
		}
	}
	t.Cleanup(stop)
	deadline := time.Now().Add(5 * time.Second)
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	for time.Now().Before(deadline) {
		if binary == "/sing-box" {
			// Its inbounds can already serve DNS while startup is still
			// in progress. SIGTERM at that point cancels startup.
			output, err := os.ReadFile(logs)
			requireOK(t, err)
			if bytes.Contains(output, []byte("sing-box started")) {
				return stop, logs
			}
			time.Sleep(20 * time.Millisecond)
			continue
		}
		if checkMihomoListeners(ctx, "127.0.0.1:17890", fixtureDNS) == nil {
			return stop, logs
		}
		time.Sleep(20 * time.Millisecond)
	}
	output, _ := os.ReadFile(logs)
	t.Fatalf("fixture core did not start: %s", output)
	return nil, ""
}

func checkMihomoListeners(ctx context.Context, socksAddress string, dns engine.DNSEndpoint) error {
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp4", socksAddress)
	if err != nil {
		return err
	}
	if err := conn.Close(); err != nil {
		return err
	}
	// The SOCKS port can open before UDP DNS. A TXT probe leaves the fake-IP
	// allocation order available for the test's first A question.
	return engine.ProbeDNS(ctx, dns)
}

func TestMihomoStartupWaitsForDNS(t *testing.T) {
	socks, err := net.Listen("tcp4", "127.0.0.1:0")
	requireOK(t, err)
	defer socks.Close()
	dns, err := net.ListenPacket("udp4", "127.0.0.1:0")
	requireOK(t, err)
	defer dns.Close()
	endpoint := engine.DNSEndpoint{Enabled: true, Host: "127.0.0.1", Port: uint16(dns.LocalAddr().(*net.UDPAddr).Port)}

	// SOCKS accepts connections immediately; DNS initially ignores its query.
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if err := checkMihomoListeners(ctx, socks.Addr().String(), endpoint); err == nil {
		t.Fatal("fixture accepted SOCKS before DNS could answer")
	}

	requireOK(t, dns.SetReadDeadline(time.Now().Add(2*time.Second)))
	var packet [512]byte
	_, _, err = dns.ReadFrom(packet[:]) // discard the unanswered startup query
	requireOK(t, err)
	result := make(chan error, 1)
	go func() { result <- checkMihomoListeners(t.Context(), socks.Addr().String(), endpoint) }()
	n, peer, err := dns.ReadFrom(packet[:])
	requireOK(t, err)
	if n < 17 || !bytes.Equal(packet[n-4:n], []byte{0, 16, 0, 1}) {
		t.Fatal("startup must use a nonallocating TXT/IN question")
	}
	packet[2], packet[3] = 0x81, 0x83 // NXDOMAIN
	_, err = dns.WriteTo(packet[:n], peer)
	requireOK(t, err)
	requireOK(t, <-result)
}

func mihomoConfig(store, filter bool) string {
	exclusions := "[]"
	if filter {
		exclusions = "['+.invalid']"
	}
	return fmt.Sprintf(`socks-port: 17890
log-level: debug
mode: rule
profile:
  store-fake-ip: %t
dns:
  enable: true
  ipv6: false
  listen: 127.0.0.1:17874
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  fake-ip-filter: %s
  nameserver: [127.0.0.1:17853]
rules:
  - MATCH,REJECT
`, store, exclusions)
}

const singBoxConfig = `{
  "dns": {
    "servers": [
      {"type":"fakeip","tag":"fake","inet4_range":"198.18.0.0/15"},
      {"type":"udp","tag":"local","server":"127.0.0.1","server_port":17853}
    ],
    "rules":[{"query_type":["A"],"action":"route","server":"fake"}],
    "final":"local"
  },
  "inbounds":[{"type":"direct","tag":"dns-in","listen":"127.0.0.1","listen_port":17874}],
  "route":{"default_domain_resolver":"local","rules":[{"inbound":["dns-in"],"action":"hijack-dns"}]}
}`

func lookup(t *testing.T, name string) (net.IP, error) {
	t.Helper()
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, dnsAddress)
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	ips, err := r.LookupIP(ctx, "ip4", name+".")
	if err != nil {
		return nil, err
	}
	if len(ips) != 1 || ips[0].To4() == nil || ips[0].To4()[0] != 198 || ips[0].To4()[1] != 18 {
		t.Fatalf("expected one fixture fake IPv4 address, got %v", ips)
	}
	return ips[0], nil
}

// Send an inert byte to the old numeric destination via a SOCKS5 UDP association.
// This exercises the reverse lookup used to label a UDP flow without an NTP client.
func checkClockDatagram(t *testing.T, ip net.IP, logs, expected string) {
	t.Helper()
	c, err := net.Dial("tcp4", "127.0.0.1:17890")
	requireOK(t, err)
	defer c.Close()
	requireOK(t, c.SetDeadline(time.Now().Add(2*time.Second)))
	_, err = c.Write([]byte{5, 1, 0})
	requireOK(t, err)
	var hello [2]byte
	_, err = io.ReadFull(c, hello[:])
	requireOK(t, err)
	if hello != [2]byte{5, 0} {
		t.Fatal("SOCKS negotiation failed")
	}
	_, err = c.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	requireOK(t, err)
	var reply [10]byte
	_, err = io.ReadFull(c, reply[:])
	requireOK(t, err)
	if reply[0] != 5 || reply[1] != 0 || reply[3] != 1 {
		t.Fatal("SOCKS UDP association failed")
	}
	dst := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(reply[8])<<8 | int(reply[9])}
	udp, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 123}, dst)
	requireOK(t, err)
	defer udp.Close()
	payload := append([]byte{0, 0, 0, 1}, ip.To4()...)
	payload = append(payload, 0, 123, 1)
	want := ":123 --> " + expected + ":123"
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		_, err = udp.Write(payload)
		requireOK(t, err)
		time.Sleep(50 * time.Millisecond)
		output, err := os.ReadFile(logs)
		requireOK(t, err)
		for _, line := range strings.Split(string(output), "\n") {
			if strings.Contains(line, "[UDP]") && strings.Contains(line, want) {
				return
			}
		}
	}
	t.Fatal("expected UDP/123 reverse mapping was not logged")
}

func TestFakeIPAfterRestart(t *testing.T) {
	binary := isolatedBinary(t, "mihomo")
	startResolver(t)
	for _, store := range []bool{false, true} {
		t.Run(fmt.Sprintf("store=%t", store), func(t *testing.T) {
			dir := t.TempDir()
			config := mihomoConfig(store, false)
			stop, _ := startCore(t, binary, dir, config)
			oldIP, err := lookup(t, clockName)
			requireOK(t, err)
			stop()
			_, logs := startCore(t, binary, dir, config)
			probeIP, err := lookup(t, probeName)
			requireOK(t, err)
			if probeIP.Equal(oldIP) == store {
				t.Fatalf("unexpected address reuse with store=%t", store)
			}
			expected := probeName
			if store {
				expected = clockName
			}
			checkClockDatagram(t, oldIP, logs, expected)
		})
	}
	t.Run("filter invalid", func(t *testing.T) {
		startCore(t, binary, t.TempDir(), mihomoConfig(false, true))
		_, err := lookup(t, probeName)
		var dnsErr *net.DNSError
		if !errors.As(err, &dnsErr) || !dnsErr.IsNotFound {
			t.Fatalf("expected no address for filtered name, got %v", err)
		}
		_, err = lookup(t, clockName)
		requireOK(t, err)
	})
}

// Forward one real readiness exchange so the test observes the core's response
// code independently of both the upstream setting and ProbeDNS's return value.
func observeProbe(t *testing.T, upstreamTXT *atomic.Value) (rcode byte, probeErr error) {
	t.Helper()
	relay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	requireOK(t, err)
	defer relay.Close()
	core, err := net.Dial("udp4", dnsAddress)
	requireOK(t, err)
	defer core.Close()
	deadline := time.Now().Add(2 * time.Second)
	requireOK(t, relay.SetDeadline(deadline))
	requireOK(t, core.SetDeadline(deadline))
	result := make(chan error, 1)
	endpoint := engine.DNSEndpoint{Enabled: true, Host: "127.0.0.1", Port: uint16(relay.LocalAddr().(*net.UDPAddr).Port)}
	go func() { result <- engine.ProbeDNS(context.Background(), endpoint) }()
	var packet [4096]byte
	n, peer, err := relay.ReadFromUDP(packet[:])
	requireOK(t, err)
	if n < 17 {
		t.Fatal("probe sent a truncated DNS question")
	}
	// Boxctl sends one question and no additional records. Core resolvers can
	// choose a different transaction ID and append EDNS when forwarding.
	question := string(packet[12:n])
	if upstreamTXT.Load() == question {
		t.Fatal("probe reused the preceding upstream question")
	}
	_, err = core.Write(packet[:n])
	requireOK(t, err)
	n, err = core.Read(packet[:])
	requireOK(t, err)
	if n < 12 || packet[2]&0x80 == 0 {
		t.Fatal("core returned an invalid DNS response header")
	}
	_, err = relay.WriteToUDP(packet[:n], peer)
	requireOK(t, err)
	if upstreamTXT.Load() != question {
		t.Fatal("upstream did not receive this probe's TXT question")
	}
	return packet[3] & 15, <-result
}

func TestReadinessWithFakeIP(t *testing.T) {
	for _, name := range []string{"mihomo", "sing-box"} {
		t.Run(name, func(t *testing.T) {
			binary := isolatedBinary(t, name)
			setFailure, upstreamTXT := startResolver(t)
			config := mihomoConfig(false, false)
			if name == "sing-box" {
				config = singBoxConfig
			}
			startCore(t, binary, t.TempDir(), config)
			before, err := lookup(t, clockName)
			requireOK(t, err)
			rcode, err := observeProbe(t, upstreamTXT)
			if rcode != 3 || err != nil {
				t.Fatalf("expected accepted NXDOMAIN, got RCODE %d, error %v", rcode, err)
			}
			after, err := lookup(t, "second.fixture.test")
			requireOK(t, err)
			first, _ := netip.AddrFromSlice(before.To4())
			second, _ := netip.AddrFromSlice(after.To4())
			if first.Next() != second {
				t.Fatal("readiness consumed a fake-IP allocation between fixture names")
			}
			setFailure(true)
			rcode, err = observeProbe(t, upstreamTXT)
			if rcode != 2 || err == nil || !strings.Contains(err.Error(), "failure response code 2") {
				t.Fatalf("expected rejected SERVFAIL, got RCODE %d, error %v", rcode, err)
			}
		})
	}
}
