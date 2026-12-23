package config

import (
	"errors"
	"strings"

	"go.yaml.in/yaml/v3"
)

var errUnsafeRouting = errors.New("cannot enforce Mihomo fail-closed routing")

// Harden only the disposable runtime. The editor, subscription and firewall
// collector must continue to see the user's original rules.
func hardenMihomo(source []byte) ([]byte, error) {
	doc, root, err := mutableMihomoDocument(source)
	if err != nil {
		return nil, err
	}
	changed := false
	seen := map[*yaml.Node]bool{}
	for i := 0; i < len(root.Content); i += 2 {
		key := root.Content[i]
		value, ok := resolvedYAMLNode(root.Content[i+1])
		if !ok || key.Kind != yaml.ScalarNode || key.Tag == "!!merge" {
			return nil, errUnsafeRouting
		}
		if value.Tag == "!!null" {
			continue
		}
		switch key.Value {
		case "proxy-groups":
			if value.Kind != yaml.SequenceNode {
				return nil, errUnsafeRouting
			}
			for _, item := range value.Content {
				group, ok := resolvedYAMLNode(item)
				if !ok || group.Kind != yaml.MappingNode {
					return nil, errUnsafeRouting
				}
				// Explicit value also overrides an inherited YAML merge default.
				setMappingScalar(group, "empty-fallback", "REJECT")
				changed = true
			}
		case "rules", "sub-rules":
			lists := []*yaml.Node{value}
			if key.Value == "sub-rules" {
				if value.Kind != yaml.MappingNode {
					return nil, errUnsafeRouting
				}
				lists = nil
				for j := 1; j < len(value.Content); j += 2 {
					lists = append(lists, value.Content[j])
				}
			}
			for _, list := range lists {
				list, ok := resolvedYAMLNode(list)
				if !ok || list.Kind != yaml.SequenceNode {
					return nil, errUnsafeRouting
				}
				if seen[list] {
					continue
				}
				seen[list] = true
				var guarded []*yaml.Node
				for _, entry := range list.Content {
					rule, ok := resolvedYAMLNode(entry)
					if !ok || rule.Kind != yaml.ScalarNode {
						return nil, errUnsafeRouting
					}
					guarded = append(guarded, entry)
					if reject := rejectSkippedRule(rule.Value); reject != "" {
						guarded = append(guarded, yamlText(reject))
						changed = true
					}
				}
				list.Content = guarded
			}
		}
	}
	if !changed {
		return source, nil
	}
	return encodeMutableMihomoDocument(doc)
}

func yamlText(s string) *yaml.Node { return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: s} }

// Mirror Mihomo ParseRulePayload. A UDP-incompatible target causes match()
// to continue scanning, potentially reaching a later DIRECT or implicit DIRECT.
func rejectSkippedRule(raw string) string {
	fields := strings.Split(raw, ",")
	target := 2
	switch strings.ToUpper(strings.TrimSpace(fields[0])) {
	case "MATCH":
		target = 1
	case "SUB-RULE":
		return ""
	case "NOT", "OR", "AND", "DOMAIN-REGEX", "PROCESS-NAME-REGEX", "PROCESS-PATH-REGEX":
		target = len(fields) - 1
	}
	if target >= len(fields) {
		return ""
	} // native validation rejects malformed rules
	switch strings.TrimSpace(fields[target]) {
	case "DIRECT", "REJECT", "REJECT-DROP", "PASS":
		return ""
	}
	fields[target] = "REJECT"
	return strings.Join(fields, ",")
}
