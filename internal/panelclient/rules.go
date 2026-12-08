package panelclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Rules are indexed in a specific saved profile revision. Runtime indices can
// include generated or provider rules and must never address this document.
func (c *Client) savedRules(ctx context.Context, a Action, path string, in Input) (json.RawMessage, error) {
	var data json.RawMessage
	var err error
	if a.ID == "rules.configured" {
		data, _, err = c.profileDocument(ctx, path, in.Params["id"])
	} else {
		data, err = c.call(ctx, "GET", path, Input{}, nil)
		if unavailable(err, false) {
			return nil, legacyWriteError()
		}
		if unavailable(err, true) {
			return nil, fmt.Errorf("%w; a rule edit requires a profile-addressed config endpoint", err)
		}
	}
	if err != nil {
		return nil, err
	}
	var doc struct{ Format, Content, Revision string }
	if err = json.Unmarshal(data, &doc); err != nil || doc.Revision == "" {
		return nil, errors.New("invalid profile config document")
	}
	if a.ID != "rules.configured" && in.Params["revision"] != doc.Revision {
		return nil, &HTTPError{409, "revision_conflict", "Profile has changed since the rules were read"}
	}
	rules, save, err := profileRules(doc.Format, doc.Content)
	if err != nil {
		return nil, err
	}
	if a.ID == "rules.configured" {
		return json.Marshal(map[string]any{"revision": doc.Revision, "rules": rules, "format": doc.Format})
	}
	index := len(rules)
	if v := in.Params["index"]; v != "" {
		index, err = strconv.Atoi(v)
		if err != nil || index < 0 || index > len(rules) || (index == len(rules) && a.ID != "rules.create") {
			return nil, invalid("rule index is outside this revision")
		}
	}
	var body struct{ Rule json.RawMessage }
	if a.ID != "rules.delete" {
		if err = json.Unmarshal(in.Body, &body); err != nil || len(body.Rule) == 0 {
			return nil, invalid("expected a rule field")
		}
		switch doc.Format {
		case "yaml":
			var s string
			if json.Unmarshal(body.Rule, &s) != nil || strings.TrimSpace(s) == "" {
				return nil, invalid("Mihomo requires a nonempty rule string")
			}
		case "json":
			if body.Rule[0] != '{' {
				return nil, invalid("sing-box requires a JSON rule object")
			}
		}
	}
	switch a.ID {
	case "rules.create":
		rules = append(rules, nil)
		copy(rules[index+1:], rules[index:])
		rules[index] = body.Rule
	case "rules.update":
		rules[index] = body.Rule
	case "rules.delete":
		rules = append(rules[:index], rules[index+1:]...)
	}
	content, err := save(rules)
	if err != nil {
		return nil, err
	}
	apply, err := applyMode(in.Params["apply"])
	if err != nil {
		return nil, err
	}
	update, _ := json.Marshal(map[string]string{"revision": doc.Revision, "content": content, "apply": apply})
	return c.call(ctx, "PUT", path, Input{Body: update}, nil)
}

type encodeRules func([]json.RawMessage) (string, error)

func profileRules(format, content string) ([]json.RawMessage, encodeRules, error) {
	if format == "json" {
		var root, route map[string]json.RawMessage
		if json.Unmarshal([]byte(content), &root) != nil || root == nil {
			return nil, nil, errors.New("invalid JSON profile")
		}
		if raw, ok := root["route"]; ok {
			if json.Unmarshal(raw, &route) != nil || route == nil {
				return nil, nil, errors.New("invalid route object")
			}
		} else {
			route = map[string]json.RawMessage{}
		}
		rules := []json.RawMessage{}
		if raw, ok := route["rules"]; ok {
			if json.Unmarshal(raw, &rules) != nil || rules == nil {
				return nil, nil, errors.New("invalid route.rules array")
			}
		}
		return rules, func(next []json.RawMessage) (string, error) {
			route["rules"], _ = json.Marshal(next)
			root["route"], _ = json.Marshal(route)
			b, err := json.MarshalIndent(root, "", "  ")
			return string(b) + "\n", err
		}, nil
	}
	if format != "yaml" {
		return nil, nil, fmt.Errorf("unsupported rule profile format %q", format)
	}
	var doc, extra yaml.Node
	dec := yaml.NewDecoder(strings.NewReader(content))
	if dec.Decode(&doc) != nil || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode || !errors.Is(dec.Decode(&extra), io.EOF) {
		return nil, nil, errors.New("expected a single YAML profile mapping")
	}
	root := doc.Content[0]
	var node *yaml.Node
	for i := 0; i < len(root.Content); i += 2 {
		if root.Content[i].Value == "rules" {
			if node != nil {
				return nil, nil, errors.New("duplicate rules key")
			}
			node = root.Content[i+1]
		}
	}
	if node == nil {
		for i := 0; i < len(root.Content); i += 2 {
			if root.Content[i].Tag == "!!merge" {
				return nil, nil, errors.New("edit inherited rules in the profile editor")
			}
		}
		node = &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		root.Content = append(root.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "rules"}, node)
	}
	if node.Kind != yaml.SequenceNode || node.Anchor != "" {
		return nil, nil, errors.New("edit shared or non-sequence rules in the profile editor")
	}
	// Reuse unchanged YAML nodes to retain scalar style and attached comments.
	rules := make([]json.RawMessage, 0, len(node.Content))
	original := map[string][]*yaml.Node{}
	for _, n := range node.Content {
		if n.Kind != yaml.ScalarNode || n.Tag != "!!str" || n.Anchor != "" {
			return nil, nil, errors.New("expected a list of independent Mihomo rule strings")
		}
		raw, _ := json.Marshal(n.Value)
		rules = append(rules, raw)
		original[n.Value] = append(original[n.Value], n)
	}
	return rules, func(next []json.RawMessage) (string, error) {
		node.Content = nil
		for _, raw := range next {
			var v string
			if err := json.Unmarshal(raw, &v); err != nil {
				return "", err
			}
			n := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: v}
			if old := original[v]; len(old) > 0 {
				n = old[0]
				original[v] = old[1:]
			}
			node.Content = append(node.Content, n)
		}
		var buf strings.Builder
		enc := yaml.NewEncoder(&buf)
		enc.SetIndent(2)
		if err := enc.Encode(&doc); err != nil {
			return "", errors.New("cannot encode updated YAML profile")
		}
		if err := enc.Close(); err != nil {
			return "", err
		}
		return buf.String(), nil
	}, nil
}
