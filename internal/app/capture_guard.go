package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"github.com/kontsevoye/boxctl/internal/engine"
	"github.com/kontsevoye/boxctl/internal/platform/openwrt"
	"github.com/kontsevoye/boxctl/internal/state"
)

const captureGuardTable = "boxctl_capture_guard"
const serviceRepliesTable = "boxctl_capture_replies"
const captureGuardSnapshot = ".boxctl/capture-guard.json"
const captureGuardModeFile = "capture-guard-mode"
const fw4GuardFile = "/etc/nftables.d/88-boxctl-capture-guard.nft"

type captureGuard struct {
	runner      openwrt.Runner
	file        string
	owner       string
	afterReload func(context.Context) error
	applyFailed bool // serialized by the gateway transaction
}

func (guard *captureGuard) run(ctx context.Context, name string, args []string, input string) ([]byte, error) {
	result, err := guard.runner.Run(ctx, openwrt.Command{Name: name, Args: args, Stdin: []byte(input)})
	if err != nil {
		return nil, err
	}
	if result.ExitCode != 0 {
		return nil, fmt.Errorf("%s: %s", name, strings.TrimSpace(string(result.Stderr)))
	}
	return result.Stdout, nil
}

func (guard *captureGuard) current(ctx context.Context, name string) (string, error) {
	result, err := guard.runner.Run(ctx, openwrt.Command{Name: "nft", Args: []string{"-j", "-t", "list", "table", "inet", name}})
	if err != nil {
		return "", err
	}
	if result.ExitCode != 0 {
		if strings.Contains(strings.ToLower(string(result.Stderr)), "no such file") {
			return "", nil
		}
		return "", fmt.Errorf("inspect capture guard: %s", strings.TrimSpace(string(result.Stderr)))
	}
	var listing struct {
		NFTables []struct {
			Table *struct{ Family, Name, Comment string } `json:"table"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(result.Stdout, &listing); err != nil {
		return "", err
	}
	for _, item := range listing.NFTables {
		if table := item.Table; table != nil && table.Name == name && table.Family == "inet" && strings.HasPrefix(table.Comment, guard.owner+" ") {
			return table.Comment, nil
		}
	}
	return "", errors.New("refusing to modify foreign capture guard table")
}

var guardObjectName = regexp.MustCompile(`^boxctl_guard_([0-9]+_)?(original|reply|forward|output|routed_output|capture4|bypass4|source4|servers4|admin4|admin6|admin_output)$`)

func (guard *captureGuard) retireBootChains(ctx context.Context, release bool) error {
	// fw4 can retain empty chains and sets across reload. List all objects
	// with their comments; remove only those generated for this data root.
	result, err := guard.runner.Run(ctx, openwrt.Command{Name: "nft", Args: []string{"-j", "-t", "list", "table", "inet", "fw4"}})
	if err != nil {
		return err
	}
	if result.ExitCode != 0 {
		if strings.Contains(strings.ToLower(string(result.Stderr)), "no such file") {
			return nil
		}
		return fmt.Errorf("inspect fw4 boot guard: %s", strings.TrimSpace(string(result.Stderr)))
	}
	type object struct{ Table, Name, Comment string }
	var list struct {
		NFTables []struct {
			Chain *object `json:"chain"`
			Set   *object `json:"set"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(result.Stdout, &list); err != nil {
		return err
	}
	if list.NFTables == nil {
		return errors.New("invalid fw4 ruleset listing")
	}
	var flush, remove strings.Builder
	for _, item := range list.NFTables {
		c := item.Chain
		if c == nil || c.Table != "fw4" || !guardObjectName.MatchString(c.Name) {
			continue
		}
		hook := strings.HasSuffix(c.Name, "_forward") || strings.HasSuffix(c.Name, "_output")
		if c.Comment != guard.owner {
			if hook {
				return errors.New("foreign fw4 capture guard chain")
			}
			continue
		}
		if release || hook {
			fmt.Fprintf(&flush, "flush chain inet fw4 %s\n", c.Name)
		}
		if release {
			fmt.Fprintf(&remove, "delete chain inet fw4 %s\n", c.Name)
		}
	}
	for _, item := range list.NFTables {
		if s := item.Set; release && s != nil && s.Table == "fw4" && guardObjectName.MatchString(s.Name) && s.Comment == guard.owner {
			fmt.Fprintf(&remove, "delete set inet fw4 %s\n", s.Name)
		}
	}
	if flush.Len()+remove.Len() == 0 {
		return nil
	}
	_, err = guard.run(ctx, "nft", []string{"-f", "-"}, flush.String()+remove.String())
	return err
}

// This independent table retains passive TCP endpoint tuples through plan
// replacements, fw4 reload and confirmed conntrack flush. Its fw4 copy serves
// early boot before the manager restores the independent tables.
func (guard *captureGuard) serviceReplies(ctx context.Context, enable bool) error {
	current, err := guard.current(ctx, serviceRepliesTable)
	if err != nil || (current != "") == enable {
		return err
	}
	if !enable {
		_, err = guard.run(ctx, "nft", []string{"delete", "table", "inet", serviceRepliesTable}, "")
		return err
	}
	existing, err := existingServiceReplies(os.DirFS("/proc/net"))
	if err != nil {
		return err
	}
	rules := fmt.Sprintf("table inet %s {\ncomment %q\n%s}\n", serviceRepliesTable, guard.owner+" replies-v1", openwrt.RenderServiceReplies(guard.owner)) + existing
	_, err = guard.run(ctx, "nft", []string{"-f", "-"}, rules)
	return err
}

func (guard *captureGuard) apply(ctx context.Context, plans []openwrt.GatewayPlan) (returnErr error) {
	defer func() { guard.applyFailed = returnErr != nil }()
	current, err := guard.current(ctx, captureGuardTable)
	if err != nil {
		return err
	}
	previous, err := os.ReadFile(guard.file)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	header := "# " + guard.owner + "\n"
	if err == nil && !bytes.HasPrefix(previous, []byte(header)) {
		return errors.New("refusing to overwrite foreign fw4 capture guard fragment")
	}
	if len(plans) == 0 {
		if previous != nil {
			if err := os.Remove(guard.file); err != nil {
				return err
			}
			defer func() {
				if returnErr != nil {
					returnErr = errors.Join(returnErr, state.WriteFileAtomic(guard.file, previous, 0600))
				}
			}()
		}
		if err := guard.retireBootChains(ctx, true); err != nil {
			return err
		}
		if current != "" {
			if _, err := guard.run(ctx, "nft", []string{"delete", "table", "inet", captureGuardTable}, ""); err != nil {
				return err
			}
		}
		return guard.serviceReplies(ctx, false)
	}
	var chains strings.Builder
	for i, plan := range plans {
		body, err := openwrt.RenderCaptureGuard(plan, i, guard.owner)
		if err != nil {
			return err
		}
		chains.WriteString(body)
	}
	body := chains.String()
	comment := fmt.Sprintf("%s %x", guard.owner, sha256.Sum256([]byte(body)))
	boot := header + body
	trackReplies := slices.ContainsFunc(plans, func(p openwrt.GatewayPlan) bool { return p.InterceptOutput })
	if trackReplies {
		boot += openwrt.RenderServiceReplies(guard.owner)
	}
	fragment := []byte(boot)
	offload, err := openwrt.FW4FlowtableHandle(ctx, guard.runner)
	if err != nil {
		return err
	}
	if current == comment && bytes.Equal(previous, fragment) {
		return guard.serviceReplies(ctx, trackReplies)
	}
	txn := ""
	if current != "" {
		txn = "delete table inet " + captureGuardTable + "\n"
	}
	// A pending marker makes interrupted fw4 reload/flow eviction retriable.
	pending := txn + fmt.Sprintf("table inet %s {\ncomment %q\n%s}\n", captureGuardTable, guard.owner+" pending", body)
	if _, err = guard.run(ctx, "nft", []string{"-c", "-f", "-"}, pending); err != nil {
		return err
	}
	if _, err = guard.run(ctx, "nft", []string{"-f", "-"}, pending); err != nil {
		return err
	}
	if trackReplies {
		if err := guard.serviceReplies(ctx, true); err != nil {
			return err
		}
	}
	if !bytes.Equal(previous, fragment) {
		if err := state.WriteFileAtomic(guard.file, fragment, 0600); err != nil {
			return err
		}
	}
	if offload != 0 {
		if err := guard.retireFlowtable(ctx, offload); err != nil {
			return err
		}
	} else if err = guard.retireBootChains(ctx, false); err != nil {
		return err
	}
	// Commit the verified generation without a rule-free interval.
	txn = "delete table inet " + captureGuardTable + "\n" + fmt.Sprintf("table inet %s {\ncomment %q\n%s}\n", captureGuardTable, comment, body)
	_, err = guard.run(ctx, "nft", []string{"-f", "-"}, txn)
	if err == nil && !trackReplies {
		return guard.serviceReplies(ctx, false)
	}
	return err
}

func (guard *captureGuard) retireFlowtable(ctx context.Context, handle uint64) error {
	if _, err := guard.run(ctx, "fw4", []string{"reload"}, ""); err != nil {
		return err
	}
	current, err := openwrt.FW4FlowtableHandle(ctx, guard.runner)
	if err != nil {
		return err
	}
	if current == handle {
		return errors.New("fw4 did not replace its active flowtable")
	}
	if guard.afterReload != nil {
		return guard.afterReload(ctx)
	}
	return nil
}

// An explicit router reset must retire stale fast paths even when the
// classifier digest is unchanged. Reconcile a pending transition first.
func (activation *OpenWrtActivation) resetOffload(ctx context.Context) string {
	result := "failed"
	err := activation.withTransaction(ctx, false, func() error {
		before, err := openwrt.FW4FlowtableHandle(ctx, activation.guard.runner)
		if err != nil {
			return err
		}
		if err := activation.restoreGuardLocked(ctx); err != nil {
			return err
		}
		current, err := openwrt.FW4FlowtableHandle(ctx, activation.guard.runner)
		if err != nil {
			return err
		}
		if current == 0 && before == 0 {
			result = "none"
			return nil
		}
		if current != 0 && (before == 0 || current == before) {
			if err := activation.guard.retireFlowtable(ctx, current); err != nil {
				return err
			}
		}
		result = "retired"
		return nil
	})
	if err != nil {
		return "failed"
	}
	return result
}

func (activation *OpenWrtActivation) guardDisabled() (bool, error) {
	mode, err := activation.Locks.Read(captureGuardModeFile)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return string(mode) == "off", err
}

// A transition retains both classifications until the new generation passes
// its post-activation probe. Deactivation and manager recovery replay the
// complete snapshot, including after a failed target and a failed rollback.
func (activation *OpenWrtActivation) loadGuardPlans(ctx context.Context) ([]openwrt.GatewayPlan, error) {
	content, err := activation.State.Read(captureGuardSnapshot)
	if err == nil {
		var plans []openwrt.GatewayPlan
		if err := json.Unmarshal(content, &plans); err != nil {
			return nil, err
		}
		if len(plans) == 0 {
			return nil, errors.New("empty capture guard snapshot")
		}
		return plans, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	active, err := activation.loadActiveGatewayState()
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	// An older installation published its actual ingress policy before
	// directional LAN hints existed. Preserve its plan and supplement only
	// those hints; ambiguity retains the conservative classifier.
	if len(active.Plan.IncludeInterfaces) == 0 && len(active.Plan.GuardLANInterfaces) == 0 {
		if topology, err := activation.gateway.Detect(ctx); err == nil {
			active.Plan.GuardLANInterfaces = topology.LANInterfaces
		}
	}
	return []openwrt.GatewayPlan{active.Plan}, nil
}

func (activation *OpenWrtActivation) protect(ctx context.Context, plan *openwrt.GatewayPlan, commit bool) (returnErr error) {
	if activation.guard == nil {
		return nil
	}
	if mode := activation.pendingGuardMode; mode != nil {
		if err := activation.applyGuardModeLocked(ctx, *mode); err != nil {
			return err
		}
		defer func() {
			if returnErr == nil {
				activation.pendingGuardMode = nil
			}
		}()
	}
	disabled, err := activation.guardDisabled()
	if err != nil || disabled {
		return err
	}
	plans, err := activation.loadGuardPlans(ctx)
	if err != nil {
		return err
	}
	if plan != nil {
		if _, err := openwrt.RenderCaptureGuard(*plan, 0, activation.guard.owner); err != nil {
			return err
		}
		if commit {
			plans = []openwrt.GatewayPlan{*plan}
		} else if !slices.ContainsFunc(plans, func(p openwrt.GatewayPlan) bool { return reflect.DeepEqual(p, *plan) }) {
			plans = append(plans, *plan)
		}
	}
	if len(plans) == 0 {
		return nil
	}
	return activation.applyGuardPlans(ctx, plans, commit)
}

func (activation *OpenWrtActivation) applyGuardPlans(ctx context.Context, plans []openwrt.GatewayPlan, commit bool) error {
	// Persist a widening before changing the kernel so recovery can replay
	// it. Keep the durable union until narrowing succeeds in the kernel.
	if !commit {
		if err := activation.saveGuardPlans(plans); err != nil {
			return err
		}
	}
	if err := activation.guard.apply(ctx, plans); err != nil || !commit {
		return err
	}
	return activation.saveGuardPlans(plans)
}

func (activation *OpenWrtActivation) saveGuardPlans(plans []openwrt.GatewayPlan) error {
	data, err := json.Marshal(plans)
	if err != nil {
		return err
	}
	current, err := activation.State.Read(captureGuardSnapshot)
	if err == nil && bytes.Equal(data, current) {
		return nil
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return activation.State.Write(captureGuardSnapshot, data, 0600)
}

// A hotplug refresh replaces only the previously published active topology.
// Other generations in the snapshot belong to an in-progress transition.
func (activation *OpenWrtActivation) commitRefreshedGuard(ctx context.Context, previous, refreshed openwrt.GatewayPlan) error {
	if activation.guard == nil || reflect.DeepEqual(previous, refreshed) {
		return nil
	}
	disabled, err := activation.guardDisabled()
	if err != nil || disabled {
		return err
	}
	plans, err := activation.loadGuardPlans(ctx)
	if err != nil {
		return err
	}
	plans = slices.DeleteFunc(plans, func(p openwrt.GatewayPlan) bool {
		return reflect.DeepEqual(p, previous) || reflect.DeepEqual(p, refreshed)
	})
	return activation.applyGuardPlans(ctx, append(plans, refreshed), true)
}

func (activation *OpenWrtActivation) restoreGuardLocked(ctx context.Context) error {
	return activation.protect(ctx, nil, false)
}

func (activation *OpenWrtActivation) CommitCapture(ctx context.Context) error {
	if activation.guard == nil {
		return nil
	}
	enabled, err := activation.gatewayModeFor(ctx)
	if err != nil {
		return err
	}
	return activation.withTransaction(ctx, false, func() error {
		if !enabled {
			if err := activation.guard.apply(ctx, nil); err != nil {
				return err
			}
			return activation.State.RemoveRegular(captureGuardSnapshot)
		}
		active, err := activation.loadActiveGatewayState()
		if err != nil {
			return err
		}
		return activation.protect(ctx, &active.Plan, true)
	})
}

func (activation *OpenWrtActivation) configureGuard(ctx context.Context, mode string) error {
	return activation.withTransaction(ctx, true, func() error {
		if err := activation.applyGuardModeLocked(ctx, mode); err != nil {
			return err
		}
		return activation.restoreGuardLocked(ctx)
	})
}

func (activation *OpenWrtActivation) applyGuardModeLocked(ctx context.Context, mode string) error {
	if mode != "" && mode != "enforce" && mode != "off" {
		return errors.New("invalid capture guard mode")
	}
	if mode == "off" {
		if err := activation.guard.apply(ctx, nil); err != nil {
			return err
		}
		if err := activation.State.RemoveRegular(captureGuardSnapshot); err != nil {
			return err
		}
	}
	return activation.Locks.Write(captureGuardModeFile, []byte(mode), 0600)
}

func (activation *OpenWrtActivation) PrepareCapture(ctx context.Context, prepared engine.PreparedCore) error {
	if activation.guard == nil {
		return nil
	}
	enabled, err := activation.gatewayModeFor(ctx)
	if err != nil {
		return err
	}
	if !enabled {
		return nil
	}
	return activation.withTransaction(ctx, true, func() error {
		plan, err := activation.buildPlan(ctx, prepared)
		if err != nil {
			return err
		}
		return activation.protect(ctx, &plan, false)
	})
}

// A first Start has no engine-derived classification until preparation succeeds.
// Use gateway ingress and classification-independent exemptions during that
// interval. Existing installations replay their actual plan instead.
func (activation *OpenWrtActivation) ProtectStart(ctx context.Context) error {
	if activation.guard == nil {
		return nil
	}
	enabled, err := activation.gatewayModeFor(ctx)
	if err != nil || !enabled {
		return err
	}
	return activation.withTransaction(ctx, true, func() error {
		disabled, err := activation.guardDisabled()
		if err != nil || disabled {
			return err
		}
		plans, err := activation.loadGuardPlans(ctx)
		if err != nil {
			return err
		}
		if len(plans) > 0 {
			return activation.restoreGuardLocked(ctx)
		}
		prepared := engine.PreparedCore{Capture: engine.CapturePlan{Destinations: engine.DestinationCapture{Mode: engine.DestinationCaptureAll}}}
		plan, err := activation.buildPlan(ctx, prepared)
		if err != nil {
			return err
		}
		// The eventual selective pool can include any IPv4 prefix, even an
		// explicitly reserved destination. Source/port and local input
		// exemptions are decidable before preparation; destination bypass is not.
		plan.BypassCIDRs = nil
		plan.BypassCIDRsConfigured = true
		return activation.protect(ctx, &plan, false)
	})
}

// fw4 regenerates its forward/input chains when it retires the flowtable.
// Reinstall live boxctl TUN exceptions before confirming the new guard digest.
func (activation *OpenWrtActivation) restoreFirewallAfterOffload(ctx context.Context) error {
	active, err := activation.loadActiveGatewayState()
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	plan, err := activation.refreshActiveGatewayPlan(ctx, active)
	if err != nil {
		return err
	}
	return activation.gateway.Apply(ctx, plan)
}

func (activation *OpenWrtActivation) guardApplyPending() bool {
	activation.mu.Lock()
	defer activation.mu.Unlock()
	return activation.pendingGuardMode != nil || activation.guard != nil && activation.guard.applyFailed
}

// Release only this root's generated objects during legacy rollback.
func (activation *OpenWrtActivation) releaseCaptureGuard(ctx context.Context) error {
	if err := activation.guard.apply(ctx, nil); err != nil {
		return err
	}
	return activation.State.RemoveRegular(captureGuardSnapshot)
}
