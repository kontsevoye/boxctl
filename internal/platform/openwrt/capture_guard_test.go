package openwrt

import (
	"strings"
	"testing"
)

func TestCaptureGuardForwardAndReplyClassification(t *testing.T) {
	for _, mode := range []Mode{ModeTPROXY, ModeHYBRID, ModeTUN, ModeMIXED, ModeMIXED2} {
		plan := DefaultGatewayPlan(mode)
		plan.IncludeInterfaces = []string{"br-lan"}
		plan.CaptureCIDRs = []string{"198.18.0.0/15"}
		plan.SourceBypassCIDRs = []string{"192.168.3.8/32"}
		plan.ProxyServerCIDRs = []string{"192.0.2.33/32"}
		plan.ProxyOnlyTCPPorts = []uint16{443}
		plan.InterceptOutput = true
		plan.BypassUIDs = []uint32{104}
		plan.BlockDoT = true
		plan.DNSMode = DNSRedirect
		body, err := RenderCaptureGuard(plan, 1, "fixture")
		if err != nil {
			t.Fatal(err)
		}
		for _, test := range []struct{ chain, dst, port, ingress string }{{"original", "daddr", "dport", "iifname"}, {"reply", "saddr", "sport", "oifname"}} {
			chain := strings.SplitN(strings.SplitN(body, "chain boxctl_guard_1_"+test.chain+" {", 2)[1], "\n}\n", 2)[0]
			for _, rule := range []string{test.ingress + " != { \"br-lan\" } return", "@boxctl_guard_1_source4 return", "th " + test.port + " 853 counter drop", "ip " + test.dst + " @boxctl_guard_1_servers4 return", "tcp " + test.port + " != { 443 } return", "meta nfproto != ipv4 return", "ip " + test.dst + " != @boxctl_guard_1_capture4 return", "meta l4proto { tcp, udp } counter drop"} {
				if !strings.Contains(chain, rule) {
					t.Errorf("%s %s lacks %s", mode, test.chain, rule)
				}
			}
			if !strings.Contains(chain, "meta nfproto ipv6 meta l4proto { tcp, udp } th "+test.port+" 53 counter drop") {
				t.Fatal("selective pool lost dual-stack DNS redirect protection")
			}
			if strings.Index(chain, "853 counter drop") > strings.Index(chain, "meta nfproto != ipv4 return") {
				t.Fatal("IPv6 policy skipped before explicit DoT block")
			}
		}
		if strings.Contains(body, `oifname "clash-tun" return`) != usesTUN(mode) {
			t.Fatalf("incorrect tunnel exemption for %s", mode)
		}
		for _, route := range []struct {
			fence string
			want  bool
		}{
			{`meta mark 0x00000001 oifname != "lo" counter drop`, mode != ModeTUN && mode != ModeMIXED2},
			{`meta mark 0x00000003 oifname != "clash-tun" counter drop`, usesTUN(mode)},
		} {
			if strings.Contains(body, route.fence) != route.want {
				t.Errorf("incorrect postrouting fence for %s: %s", mode, route.fence)
			}
		}
		if strings.Contains(body, "ct direction reply") || !strings.Contains(body, "meta skuid { 104 } return") {
			t.Fatal("management reply or UID exemption missing")
		}
		plan.CaptureCIDRs = nil
		body, err = RenderCaptureGuard(plan, 0, "fixture")
		if err != nil || strings.Contains(body, "meta nfproto != ipv4 return") {
			t.Fatalf("broad %s IPv6 capture escaped: %v", mode, err)
		}
	}
}

func TestExcludeGuardUsesPositiveTopologyAndConservativeFallback(t *testing.T) {
	plan := DefaultGatewayPlan(ModeTPROXY)
	plan.ExcludeInterfaces = []string{"excluded"}
	plan.GuardLANInterfaces = []string{"known-lan"}
	body, err := RenderCaptureGuard(plan, 0, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	forward := strings.SplitN(body, "chain boxctl_guard_forward {", 2)[1]
	for _, rule := range []string{
		`iifname { "excluded" } goto boxctl_guard_reply`,
		`oifname { "excluded" } goto boxctl_guard_original`,
		`iifname { "known-lan" } oifname != { "known-lan" } goto boxctl_guard_original`,
		`oifname { "known-lan" } iifname != { "known-lan" } goto boxctl_guard_reply`,
		"jump boxctl_guard_original\njump boxctl_guard_reply",
	} {
		if !strings.Contains(forward, rule) {
			t.Errorf("missing directional rule %q", rule)
		}
	}
	if strings.Contains(forward, "ct direction") {
		t.Fatal("loose conntrack orientation can flip after reset")
	}
}
