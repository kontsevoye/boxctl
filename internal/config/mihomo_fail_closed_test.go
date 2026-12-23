package config

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestMihomoFailClosed(t *testing.T) {
	out, err := hardenMihomo([]byte(`default: &base {type: select, empty-fallback: DIRECT}
proxy-groups:
  - {<<: *base, name: A, use: [nodes]}
  - {name: B, type: select, proxies: [A], empty-fallback: COMPATIBLE}
sub-rules:
  local:
    - IP-CIDR,192.0.2.0/24,A,no-resolve
rules:
  - DOMAIN,local.test,DIRECT
  - AND,((NETWORK,UDP),(DST-PORT,53)),B
  - MATCH,A
`))
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	if strings.Count(s, "empty-fallback: REJECT") != 2 || !strings.Contains(s, "IP-CIDR,192.0.2.0/24,REJECT,no-resolve") || !strings.Contains(s, "AND,((NETWORK,UDP),(DST-PORT,53)),REJECT") || !strings.Contains(s, "MATCH,REJECT") || strings.Contains(s, "local.test,REJECT") {
		t.Fatal(s)
	}
}

// Run only with an explicitly selected local binary. Each synthetic HTTP
// CONNECT endpoint returns its own byte. The raw destination counts bypasses.
func TestMihomoFailClosedEgress(t *testing.T) {
	bin := os.Getenv("BOXCTL_TEST_MIHOMO")
	if bin == "" {
		t.Skip("set BOXCTL_TEST_MIHOMO")
	}
	dir := t.TempDir()
	listen := func() net.Listener {
		l, e := net.Listen("tcp4", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { l.Close() })
		return l
	}
	free := func() string { l := listen(); a := l.Addr().String(); l.Close(); return a }
	ctl, in := free(), free()
	var direct atomic.Int32
	dst := listen()
	go func() {
		for {
			c, e := dst.Accept()
			if e != nil {
				return
			}
			direct.Add(1)
			go func() {
				defer c.Close()
				if err := c.SetDeadline(time.Now().Add(15 * time.Second)); err != nil {
					return
				}
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	proxy := func(id string) (*httptest.Server, string) {
		h := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != "CONNECT" {
				w.WriteHeader(400)
				return
			}
			c, _, e := w.(http.Hijacker).Hijack()
			if e != nil {
				return
			}
			defer c.Close()
			if err := c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
				return
			}
			fmt.Fprintf(c, "HTTP/1.1 200 OK\r\n\r\n")
			var b [1]byte
			for {
				if _, e := c.Read(b[:]); e != nil {
					return
				}
				if _, err := io.WriteString(c, id); err != nil {
					return
				}
			}
		}))
		t.Cleanup(h.Close)
		return h, strings.Split(h.Listener.Addr().String(), ":")[1]
	}
	nl, np := proxy("N")
	de, dp := proxy("D")
	provider := filepath.Join(dir, "nodes.yaml")
	writeNodes := func(includeDE bool) {
		nodes := fmt.Sprintf(`proxies:
  - {name: NL-VLESS, type: http, server: 127.0.0.1, port: %s}
  - {name: DE-Hysteria2, type: http, server: 127.0.0.1, port: %s}
`, np, dp)
		if !includeDE {
			nodes = strings.Split(nodes, "  - {name: DE")[0]
		}
		if err := os.WriteFile(provider, []byte(nodes), 0600); err != nil {
			t.Fatal(err)
		}
	}
	writeNodes(false)
	const deOnly = "(?:DE).*(Hysteria2|VLESS)"
	const both = "(?:DE|NL).*(Hysteria2|VLESS)"
	config := func(filter, target string, guard bool) []byte {
		src := []byte(fmt.Sprintf(`external-controller: %s
mode: rule
tunnels:
  - tcp/udp,%s,%s
proxy-providers:
  nodes: {type: file, path: ./nodes.yaml}
proxy-groups:
  - {name: TEST-FAST, type: select, use: [nodes], filter: '%s'}
  - {name: PROXY, type: select, proxies: [TEST-FAST]}
rules:
  - MATCH,%s
  - MATCH,DIRECT
`, ctl, in, dst.Addr(), filter, target))
		if !guard {
			return src
		}
		out, e := hardenMihomo(src)
		if e != nil {
			t.Fatal(e)
		}
		return out
	}
	path := filepath.Join(dir, "config.yaml")
	if e := os.WriteFile(path, config(deOnly, "PROXY", false), 0600); e != nil {
		t.Fatal(e)
	}
	cmd := exec.Command(bin, "-d", dir, "-f", path)
	var logs bytes.Buffer
	cmd.Stdout = &logs
	cmd.Stderr = &logs
	if e := cmd.Start(); e != nil {
		t.Fatal(e)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if t.Failed() {
			t.Log(logs.String())
		}
	}()
	client := http.Client{Transport: &http.Transport{}, Timeout: 3 * time.Second}
	api := func(method, path string, data []byte) {
		req, _ := http.NewRequest(method, "http://"+ctl+path, bytes.NewReader(data))
		req.Header.Set("Content-Type", "application/json")
		resp, e := client.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		defer resp.Body.Close()
		if resp.StatusCode >= 300 {
			t.Fatal(resp.Status)
		}
	}
	reload := func(filter, target string, guard bool) {
		data, _ := json.Marshal(map[string]string{"payload": string(config(filter, target, guard))})
		api("PUT", "/configs?force=true", data)
	}
	dial := func() net.Conn {
		c, e := net.DialTimeout("tcp", in, time.Second)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	read := func(c net.Conn) string {
		if err := c.SetDeadline(time.Now().Add(time.Second)); err != nil {
			return ""
		}
		if _, err := io.WriteString(c, "X"); err != nil {
			return ""
		}
		b, e := bufio.NewReader(c).ReadByte()
		if e != nil {
			return ""
		}
		return string(b)
	}
	check := func(want string) {
		t.Helper()
		c := dial()
		defer c.Close()
		if got := read(c); got != want {
			t.Fatalf("got %q want %q", got, want)
		}
	}
	for i := 0; i < 100; i++ {
		c, e := net.DialTimeout("tcp", ctl, 50*time.Millisecond)
		if e == nil {
			c.Close()
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	reload(deOnly, "PROXY", false)
	// The filter matches no provider entries. Node health and closing
	// existing sessions cannot fix new connections in this generation.
	check("X")
	api("DELETE", "/connections", nil)
	check("X")
	old := dial()
	if read(old) != "X" {
		t.Fatal("baseline did not bypass")
	}
	reload(both, "PROXY", true)
	check("N")
	if read(old) != "X" {
		t.Fatal("old direct tuple did not persist")
	}
	api("DELETE", "/connections", nil)
	if read(old) != "" {
		t.Fatal("old direct tuple survived close")
	}
	check("N")
	udp, e := net.ListenPacket("udp4", dst.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	defer udp.Close()
	sendUDP := func(want bool) {
		c, e := net.Dial("udp4", in)
		if e != nil {
			t.Fatal(e)
		}
		defer c.Close()
		if _, err := c.Write([]byte("test")); err != nil {
			t.Fatal(err)
		}
		if err := udp.SetReadDeadline(time.Now().Add(400 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		var buf [8]byte
		n, _, _ := udp.ReadFrom(buf[:])
		if (n > 0) != want {
			t.Fatalf("udp direct=%v want %v", n > 0, want)
		}
	}
	reload(both, "PROXY", false)
	sendUDP(true) // native UDP skips the TCP-only exit
	reload(both, "PROXY", true)
	sendUDP(false)
	nl.Close()
	check("")
	// Keep opening distinct TCP tuples through a live provider refresh and
	// both filter transitions. A refused dial is safe, a raw accept is not.
	stop := make(chan struct{})
	done := make(chan int, 1)
	go func() {
		attempts := 0
		for {
			select {
			case <-stop:
				done <- attempts
				return
			default:
			}
			c, err := net.DialTimeout("tcp", in, 100*time.Millisecond)
			if err == nil {
				if err := c.SetDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
					c.Close()
					continue
				}
				_, _ = io.WriteString(c, "X")
				var b [1]byte
				_, _ = c.Read(b[:])
				c.Close()
				attempts++
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	defer func() {
		if stop != nil {
			close(stop)
			<-done
		}
	}()
	writeNodes(true)
	reload(deOnly, "PROXY", true)
	check("D")
	de.Close()
	check("")
	writeNodes(false)
	api("PUT", "/providers/proxies/nodes", nil)
	check("")
	sendUDP(false)
	// A reachable NL endpoint cannot repair an empty selection. A fresh
	// connection must remain blocked until the matching filter returns.
	_, np = proxy("N")
	writeNodes(false)
	api("PUT", "/providers/proxies/nodes", nil)
	check("")
	api("DELETE", "/connections", nil)
	check("")
	reload(both, "PROXY", true)
	check("N")
	close(stop)
	attempts := <-done
	stop = nil
	if attempts < 2 {
		t.Fatalf("insufficient reload probes: %d", attempts)
	}
	t.Logf("concurrent TCP probes: %d", attempts)
	if direct.Load() != 3 {
		t.Fatal("unexpected direct TCP")
	}
	reload(both, "DIRECT", true)
	check("X")
	sendUDP(true)
}
