package openwrt

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// RenderCaptureGuard returns chains suitable both for a dedicated live table
// and for fw4's atomic boot/reload transaction. Successful local capture never
// traverses forward. TUN-bound packets may forward only into the core device.
func RenderCaptureGuard(plan GatewayPlan, generation int, owner string) (string, error) {
	plan = normalizedPlan(plan)
	if err := Validate(plan); err != nil {
		return "", err
	}
	prefix := "boxctl_guard_"
	if generation > 0 {
		prefix += fmt.Sprintf("%d_", generation)
	}
	var b strings.Builder
	renderOwnedAddressSet(&b, prefix+"capture4", plan.CaptureCIDRs, owner)
	renderOwnedAddressSet(&b, prefix+"bypass4", plan.BypassCIDRs, owner)
	renderOwnedAddressSet(&b, prefix+"source4", plan.SourceBypassCIDRs, owner)
	renderOwnedAddressSet(&b, prefix+"servers4", plan.ProxyServerCIDRs, owner)
	for _, reply := range []bool{false, true} {
		name, ingress, egress := "original", "iifname", "oifname"
		src, dst, port := "saddr", "daddr", "dport"
		if reply {
			name, ingress, egress = "reply", "oifname", "iifname"
			src, dst, port = "daddr", "saddr", "sport"
		}
		fmt.Fprintf(&b, "chain %s%s {\ncomment %q\n", prefix, name, owner)
		renderInterfaceBypass(&b, plan, ingress)
		if len(plan.IncludeInterfaces) > 0 {
			fmt.Fprintf(&b, "%s { %s } return\n", egress, quoteStrings(plan.IncludeInterfaces))
		}
		if len(plan.SourceBypassCIDRs) > 0 {
			fmt.Fprintf(&b, "ip %s @%ssource4 return\n", src, prefix)
		}
		if plan.BlockDoT {
			fmt.Fprintf(&b, "meta l4proto { tcp, udp } th %s 853 counter drop\n", port)
		}
		renderGuardDestinations(&b, plan, prefix, dst, port, false)
		b.WriteString("}\n")
	}
	fmt.Fprintf(&b, "chain %sforward {\ntype filter hook forward priority -11; policy accept;\ncomment %q\n", prefix, owner)
	if usesTUN(plan.Mode) {
		fmt.Fprintf(&b, "iifname %q return\noifname %q return\n", plan.TUNDevice, plan.TUNDevice)
	}
	fmt.Fprintf(&b, "meta mark 0x%08x return\nmeta mark & 0x0000ff00 != 0 return\n", plan.LoopMark)
	b.WriteString("ct status dnat return\n")
	// Loose tracking can pick up an old TCP connection from either side
	// after a reset. Use the actual interface boundary when it is known.
	if len(plan.IncludeInterfaces) != 0 {
		fmt.Fprintf(&b, "jump %soriginal\njump %sreply\n", prefix, prefix)
	} else {
		if len(plan.ExcludeInterfaces) != 0 {
			wan := quoteStrings(plan.ExcludeInterfaces)
			fmt.Fprintf(&b, "iifname { %s } goto %sreply\noifname { %s } goto %soriginal\n", wan, prefix, wan, prefix)
		}
		fmt.Fprintf(&b, "ct direction reply goto %sreply\njump %soriginal\n", prefix, prefix)
	}
	b.WriteString("}\n")
	if plan.InterceptOutput {
		fmt.Fprintf(&b, "chain %soutput {\ntype filter hook output priority -11; policy accept;\ncomment %q\n", prefix, owner)
		b.WriteString("ct direction reply return\noifname \"lo\" return\nfib daddr type local return\n")
		if usesTUN(plan.Mode) {
			fmt.Fprintf(&b, "oifname %q return\n", plan.TUNDevice)
		}
		fmt.Fprintf(&b, "meta mark 0x%08x return\nmeta mark & 0x0000ff00 != 0 return\n", plan.LoopMark)

		renderProtocolPorts(&b, "tcp", "sport", plan.BypassTCPPorts, false)
		renderProtocolPorts(&b, "udp", "sport", plan.BypassUDPPorts, false)
		if len(plan.BypassUIDs) > 0 {
			uids := make([]string, len(plan.BypassUIDs))
			for i, id := range plan.BypassUIDs {
				uids[i] = fmt.Sprint(id)
			}
			fmt.Fprintf(&b, "meta skuid { %s } return\n", strings.Join(uids, ", "))
		}
		renderGuardDestinations(&b, plan, prefix, "daddr", "dport", true)
		b.WriteString("}\n")
	}
	return b.String(), nil
}

func renderGuardDestinations(b *strings.Builder, plan GatewayPlan, prefix, dst, port string, output bool) {
	b.WriteString("udp sport 67 udp dport 68 return\nudp sport 68 udp dport 67 return\nudp sport 546 udp dport 547 return\nudp sport 547 udp dport 546 return\n")
	if !output {
		renderProtocolPorts(b, "tcp", port, plan.BypassTCPPorts, false)
		renderProtocolPorts(b, "udp", port, plan.BypassUDPPorts, false)
		if plan.RejectQUIC {
			fmt.Fprintf(b, "udp %s 443 counter drop\n", port)
		}
	}
	if len(plan.ProxyServerCIDRs) > 0 {
		fmt.Fprintf(b, "ip %s @%sservers4 return\n", dst, prefix)
	}
	if len(plan.BypassCIDRs) > 0 && !plan.CaptureCIDRsConfigured {
		fmt.Fprintf(b, "ip %s @%sbypass4 return\n", dst, prefix)
	}
	renderProtocolPorts(b, "tcp", port, plan.ProxyOnlyTCPPorts, true)
	renderProtocolPorts(b, "udp", port, plan.ProxyOnlyUDPPorts, true)
	if plan.CaptureCIDRsConfigured {
		if plan.DNSMode == DNSRedirect && !output {
			// DNS redirect runs before the IPv4 pool filter on both families.
			dropDNS := fmt.Sprintf("meta l4proto { tcp, udp } th %s %d counter drop\n", port, plan.RouterDNSPort)
			if len(plan.BypassCIDRs) > 0 {
				fmt.Fprintf(b, "meta nfproto ipv6 %sip %s != @%sbypass4 %s", dropDNS, dst, prefix, dropDNS)
			} else {
				b.WriteString(dropDNS)
			}
		}
		// A selective IPv4 destination set makes other families DIRECT.
		// Explicit DoT and QUIC policy was evaluated above.
		b.WriteString("meta nfproto != ipv4 return\n")
		fmt.Fprintf(b, "ip %s != @%scapture4 return\n", dst, prefix)
	}
	b.WriteString("meta l4proto { tcp, udp } counter drop\n")
}

// Replacing fw4's flowtable drains cached software and driver paths before a
// new plan is acknowledged. Never claim authority over another accelerator.
func FW4FlowtableHandle(ctx context.Context, runner Runner) (uint64, error) {
	result, err := runOK(ctx, runner, Command{Name: "nft", Args: []string{"-j", "-a", "list", "flowtables"}})
	if err != nil {
		return 0, err
	}
	var list struct {
		NFTables []struct {
			Flowtable *struct {
				Family, Table, Name string
				Handle              uint64
			} `json:"flowtable"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(result.Stdout, &list); err != nil {
		return 0, err
	}
	if list.NFTables == nil {
		return 0, errors.New("invalid nftables ruleset")
	}
	var handle uint64
	for _, item := range list.NFTables {
		if item.Flowtable != nil {
			handle = item.Flowtable.Handle
			if handle == 0 {
				return 0, errors.New("unverifiable nft flowtable handle")
			}
		}
		if ft := item.Flowtable; ft != nil && (ft.Family != "inet" || ft.Table != "fw4" || ft.Name != "ft") {
			return 0, errors.New("unmanaged nft flowtable prevents verified capture protection")
		}
	}
	return handle, nil
}
