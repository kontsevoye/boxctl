package openwrt

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

const RestartGuardTable = "boxctl_guard"
const legacyRestartGuardOwner = "boxctl:restart-guard:v1:"
const restartGuardOwner = "boxctl:restart-guard:v2:"

// RestartGuardPlan protects LAN clients during a core restart. Only verified
// recovery or explicit intervention should reopen the packet path.
type RestartGuardPlan struct {
	Protected []string `json:"protected"`
	Trusted   []string `json:"trusted"`
}

func (plan RestartGuardPlan) normalized() RestartGuardPlan {
	plan.Protected = normalizeStrings(append([]string(nil), plan.Protected...))
	plan.Trusted = normalizeStrings(append([]string(nil), plan.Trusted...))
	return plan
}

func (plan RestartGuardPlan) validate() error {
	if len(plan.Protected) == 0 || len(plan.Trusted) == 0 {
		return errors.New("openwrt: restart guard requires explicit LAN and trusted local interfaces")
	}
	for _, names := range [][]string{plan.Protected, plan.Trusted} {
		for _, name := range names {
			if !interfaceName.MatchString(name) || name == "lo" {
				return fmt.Errorf("openwrt: invalid restart guard interface %q", name)
			}
		}
	}
	return nil
}

func (plan RestartGuardPlan) comment() string {
	data, _ := json.Marshal(plan.normalized())
	digest := sha256.Sum256(data)
	return restartGuardOwner + hex.EncodeToString(digest[:])
}

// RenderRestartGuard does not install input/output hooks or rely on a list of
// current WAN devices. Stop client DNS before dnsmasq can answer with a
// fallback address, and stop routed TCP/UDP before conntrack, REDIRECT or
// TPROXY can hand traffic to a partially initialized core. Keep forward as
// a backstop for other protocols and changes in the actual outgoing route.
func RenderRestartGuard(plan RestartGuardPlan) (string, error) {
	plan = plan.normalized()
	if err := plan.validate(); err != nil {
		return "", err
	}
	quote := func(names []string) string {
		values := make([]string, len(names))
		for i, name := range names {
			values[i] = fmt.Sprintf("%q", name)
		}
		return strings.Join(values, ", ")
	}
	return fmt.Sprintf(`table inet %s {
  comment %q
  set protected_lan {
    type ifname
    elements = { %s }
  }
  set trusted_local {
    type ifname
    elements = { %s }
  }
  chain prerouting {
    type filter hook prerouting priority -310; policy accept;
    iifname @protected_lan jump restarting
  }
  chain restarting {
    meta l4proto { tcp, udp } th dport 53 counter drop
    fib daddr type { local, broadcast, multicast } return
    fib daddr oifname @trusted_local return
    meta l4proto { tcp, udp } counter drop
  }
  chain forward {
    type filter hook forward priority -10; policy accept;
    iifname @protected_lan oifname != @trusted_local counter drop
  }
}
`, RestartGuardTable, plan.comment(), quote(plan.Protected), quote(plan.Trusted)), nil
}

// CheckRestartGuardSupport rejects configured offload and any live flowtable,
// including tables created outside fw4. No router configuration is changed.
func CheckRestartGuardSupport(ctx context.Context, runner Runner) error {
	result, err := runOK(ctx, runner, Command{Name: "uci", Args: []string{"-q", "export", "firewall"}})
	if err != nil {
		return err
	}
	sections, err := parseUCISections(string(result.Stdout))
	if err != nil {
		return err
	}
	for _, section := range sections {
		if section.sectionType != "defaults" {
			continue
		}
		for _, key := range []string{"flow_offloading", "flow_offloading_hw"} {
			for _, value := range section.options[key] {
				switch strings.ToLower(value) {
				case "0", "false", "off", "no":
				default:
					return errors.New("openwrt: restart protection requires software and hardware flow offloading disabled")
				}
			}
		}
	}
	result, err = runOK(ctx, runner, Command{Name: "nft", Args: []string{"-j", "list", "ruleset"}})
	if err != nil {
		return err
	}
	var listing struct {
		NFTables []map[string]json.RawMessage `json:"nftables"`
	}
	if err := json.Unmarshal(result.Stdout, &listing); err != nil {
		return fmt.Errorf("openwrt: inspect flow offload: %w", err)
	}
	for _, object := range listing.NFTables {
		if _, exists := object["flowtable"]; exists {
			return errors.New("openwrt: restart protection is unavailable while an nftables flowtable exists")
		}
	}
	return nil
}

func inspectRestartGuard(ctx context.Context, runner Runner) (string, []byte, error) {
	result, err := runner.Run(ctx, Command{Name: "nft", Args: []string{"-j", "list", "table", "inet", RestartGuardTable}})
	if err != nil {
		return "", nil, err
	}
	if result.ExitCode != 0 {
		if nftObjectMissing(result.Stderr) {
			return "", nil, nil
		}
		return "", nil, fmt.Errorf("openwrt: inspect restart guard: %s", strings.TrimSpace(string(result.Stderr)))
	}
	var listing nftListing
	if err := json.Unmarshal(result.Stdout, &listing); err != nil {
		return "", nil, err
	}
	for _, object := range listing.NFTables {
		if object.Table == nil || object.Table.Family != "inet" || object.Table.Name != RestartGuardTable {
			continue
		}
		comment := object.Table.Comment
		prefix := restartGuardOwner
		if strings.HasPrefix(comment, legacyRestartGuardOwner) {
			prefix = legacyRestartGuardOwner
		}
		digest, err := hex.DecodeString(strings.TrimPrefix(comment, prefix))
		if !strings.HasPrefix(comment, prefix) || err != nil || len(digest) != sha256.Size {
			return "", nil, errors.New("openwrt: refusing to modify foreign inet boxctl_guard table")
		}
		return comment, result.Stdout, nil
	}
	return "", nil, errors.New("openwrt: nft returned no matching restart guard table")
}

// RecoverRestartGuard adopts the live ingress, even when settings have changed.
// v1 used timed elements, which nft wraps in elem.val. Upgrade a live v1
// table in a single transaction before starting any gateway cleanup.
func RecoverRestartGuard(ctx context.Context, runner Runner) (*RestartGuardPlan, error) {
	comment, data, err := inspectRestartGuard(ctx, runner)
	if err != nil || comment == "" {
		return nil, err
	}
	var listing struct {
		NFTables []struct {
			Set *struct {
				Name string
				Elem []json.RawMessage
			}
		}
	}
	if err := json.Unmarshal(data, &listing); err != nil {
		return nil, err
	}
	var plan RestartGuardPlan
	for _, obj := range listing.NFTables {
		if obj.Set == nil {
			continue
		}
		var names *[]string
		switch obj.Set.Name {
		case "protected_lan":
			names = &plan.Protected
		case "trusted_local":
			names = &plan.Trusted
		default:
			continue
		}
		for _, raw := range obj.Set.Elem {
			var name string
			if json.Unmarshal(raw, &name) != nil {
				var wrapped struct{ Elem struct{ Val string } }
				if err := json.Unmarshal(raw, &wrapped); err != nil {
					return nil, err
				}
				name = wrapped.Elem.Val
			}
			*names = append(*names, name)
		}
	}
	plan = plan.normalized()
	legacy := strings.HasPrefix(comment, legacyRestartGuardOwner)
	if legacy && len(plan.Protected) == 0 {
		// Already expired. There are no live ingress names to migrate.
		return &plan, nil
	}
	if err := plan.validate(); err != nil {
		return nil, err
	}
	expected := plan.comment()
	if legacy {
		expected = legacyRestartGuardOwner + strings.TrimPrefix(expected, restartGuardOwner)
	}
	if comment != expected {
		return nil, errors.New("openwrt: restart guard sets do not match the installed plan")
	}
	if legacy {
		if err := ApplyRestartGuard(ctx, runner, plan); err != nil {
			return nil, err
		}
	}
	return &plan, nil
}

// ApplyRestartGuard is serialized by the caller's host-global gateway lock.
// Preflight and commit the complete replacement, never a standalone delete.
func ApplyRestartGuard(ctx context.Context, runner Runner, plan RestartGuardPlan) error {
	body, err := RenderRestartGuard(plan)
	if err != nil {
		return err
	}
	comment, _, err := inspectRestartGuard(ctx, runner)
	if err != nil {
		return err
	}
	if comment != "" {
		if comment == plan.comment() {
			return nil
		}
		body = "delete table inet " + RestartGuardTable + "\n" + body
	}
	if _, err := runOK(ctx, runner, Command{Name: "nft", Args: []string{"-c", "-f", "-"}, Stdin: []byte(body)}); err != nil {
		return err
	}
	if _, err := runOK(ctx, runner, Command{Name: "nft", Args: []string{"-f", "-"}, Stdin: []byte(body)}); err != nil {
		return err
	}
	comment, _, err = inspectRestartGuard(ctx, runner)
	if err != nil {
		return err
	}
	if comment != plan.comment() {
		return errors.New("openwrt: restart guard installation could not be verified")
	}
	return nil
}

func RemoveRestartGuard(ctx context.Context, runner Runner) error {
	comment, _, err := inspectRestartGuard(ctx, runner)
	if err != nil || comment == "" {
		return err
	}
	body := []byte("delete table inet " + RestartGuardTable + "\n")
	if _, err := runOK(ctx, runner, Command{Name: "nft", Args: []string{"-c", "-f", "-"}, Stdin: body}); err != nil {
		return err
	}
	if _, err := runOK(ctx, runner, Command{Name: "nft", Args: []string{"-f", "-"}, Stdin: body}); err != nil {
		return err
	}
	comment, _, err = inspectRestartGuard(ctx, runner)
	if err == nil && comment != "" {
		return errors.New("openwrt: restart guard remains after removal")
	}
	return err
}
