package panelclient

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

// ErrAmbiguousResetReport indicates that a required field was repeated or
// supplied under a noncanonical spelling. Keep the original JSON as evidence.
var ErrAmbiguousResetReport = errors.New("router connection reset report has ambiguous component evidence")

// RouterResetReport contains the reported values. An absent, wrongly typed or
// conflicting field is displayed as "unreported", "invalid" or "ambiguous".
type RouterResetReport struct {
	Status, Core, Conntrack, Offload string
}

// ParseRouterReset retains the individual outcomes even when full completion
// cannot be verified. Decode object members in wire order to detect duplicates
// that unmarshalling into a struct or map would silently overwrite.
func ParseRouterReset(raw json.RawMessage) (RouterResetReport, error) {
	report := RouterResetReport{Status: "unreported", Core: "unreported", Conntrack: "unreported", Offload: "unreported"}
	fields := map[string]*string{"status": &report.Status, "core": &report.Core, "conntrack": &report.Conntrack, "offload": &report.Offload}
	seen := map[string]bool{}
	ambiguous := false
	malformed := errors.New("invalid router connection reset report")
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if open, err := decoder.Token(); err != nil || open != json.Delim('{') {
		return report, malformed
	}
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return report, malformed
		}
		key, ok := token.(string)
		var value json.RawMessage
		if !ok || decoder.Decode(&value) != nil {
			return report, malformed
		}
		for canonical, field := range fields {
			if !strings.EqualFold(key, canonical) {
				continue
			}
			if key != canonical || seen[canonical] {
				*field = "ambiguous"
				ambiguous = true
			} else {
				var text string
				if err := json.Unmarshal(value, &text); err != nil || text == "" {
					text = "invalid"
				}
				*field = text
			}
			seen[canonical] = true
			break
		}
	}
	if closeToken, err := decoder.Token(); err != nil || closeToken != json.Delim('}') {
		return report, malformed
	}
	if _, err := decoder.Token(); err != io.EOF {
		return report, malformed
	}
	if ambiguous {
		return report, ErrAmbiguousResetReport
	}
	if report.Offload == "failed" {
		return report, fmt.Errorf("router connection reset status %q: offload retirement failed", report.Status)
	}
	if report.Status != "complete" || report.Core != "closed" || report.Conntrack != "flushed" || (report.Offload != "retired" && report.Offload != "none") {
		return report, fmt.Errorf("router connection reset status %q: completion of all components was not confirmed", report.Status)
	}
	return report, nil
}
