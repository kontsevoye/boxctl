// Package mcp exposes named Boxctl panel operations over a local stdio connection.
package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/kontsevoye/boxctl/internal/buildinfo"
	"github.com/kontsevoye/boxctl/internal/panelclient"
)

// RunStdio serves either the authenticated catalogue or only the first-run
// setup tools. A setup process keeps its narrow scope for its entire lifetime.
func RunStdio(ctx context.Context, client runner, setupOnly bool) error {
	if setupOnly {
		raw, err := client.Run(ctx, "setup.status", panelclient.Input{})
		if err != nil {
			return err
		}
		var status struct{ Required *bool }
		if json.Unmarshal(raw, &status) != nil || status.Required == nil {
			return errors.New("panel did not return a valid setup status")
		}
		if !*status.Required {
			return errors.New("administrator already initialized")
		}
	}
	server, err := newServer(client, setupOnly)
	if err != nil {
		return err
	}
	return server.Run(ctx, &sdk.StdioTransport{})
}

type runner interface {
	Run(context.Context, string, panelclient.Input) (json.RawMessage, error)
}

type toolSpec struct {
	action      string
	description string
	fields      []field
}

type field struct {
	name     string
	schema   any
	optional bool
}

func newServer(client runner, setupOnly bool) (*sdk.Server, error) {
	backupDir := os.Getenv("BOXCTL_BACKUP_DIR")
	server := sdk.NewServer(&sdk.Implementation{Name: "boxctl", Version: buildinfo.Version}, nil)
	actions := make(map[string]panelclient.Action)
	for _, action := range panelclient.Actions() {
		actions[action.ID] = action
	}
	for _, spec := range inventory() {
		if setupOnly && spec.action != "setup.status" && spec.action != "setup.initialize" {
			continue
		}
		if !setupOnly && spec.action == "setup.initialize" {
			continue
		}
		action, ok := actions[spec.action]
		if !ok {
			return nil, fmt.Errorf("MCP action %q is missing from the panel catalogue", spec.action)
		}
		name := "boxctl_" + strings.NewReplacer(".", "_", "-", "_").Replace(action.ID)
		description := action.Description
		if spec.description != "" {
			description = spec.description
		}
		tool := &sdk.Tool{
			Name: name, Description: description, InputSchema: inputSchema(spec, action.Confirm),
			Annotations: &sdk.ToolAnnotations{ReadOnlyHint: (action.Method == http.MethodGet && action.ID != "backups.export") || action.Method == "BROWSER"},
		}
		validate, err := argumentValidator(tool.InputSchema)
		if err != nil {
			return nil, fmt.Errorf("MCP schema %s: %w", name, err)
		}
		server.AddTool(tool, func(ctx context.Context, req *sdk.CallToolRequest) (*sdk.CallToolResult, error) {
			args, err := validate(req.Params.Arguments)
			if err != nil {
				return result(nil, err), nil
			}
			if spec.action == "backups.import" || spec.action == "backups.export" {
				return backupTool(ctx, client, action, args, backupDir), nil
			}
			input, err := makeInput(action, args)
			if err != nil {
				return result(nil, err), nil
			}
			data, runErr := client.Run(ctx, action.ID, input)
			return result(data, runErr), nil
		})
	}
	return server, nil
}

func inputSchema(spec toolSpec, confirm bool) map[string]any {
	properties := map[string]any{}
	required := []string{}
	for _, field := range spec.fields {
		properties[field.name] = field.schema
		if !field.optional {
			required = append(required, field.name)
		}
	}
	if confirm {
		properties["confirm"] = map[string]any{"type": "boolean", "const": true, "description": "Set true to confirm this specific operation."}
		required = append(required, "confirm")
	}
	schema := map[string]any{"type": "object", "properties": properties, "required": required, "additionalProperties": false}
	switch spec.action {
	case "profiles.create":
		schema["oneOf"] = requiredAlternatives("sourceUrl", "content")
	case "subscriptions.create":
		schema["oneOf"] = requiredAlternatives("sourceUrl", "shareLinks")
	case "profiles.update", "subscriptions.update":
		inline := "content"
		if spec.action == "subscriptions.update" {
			inline = "shareLinks"
		}
		schema["not"] = map[string]any{"required": []string{"sourceUrl", inline}}
		schema["minProperties"] = 2 // ID plus at least one patch field.
		schema["allOf"] = []map[string]any{{"not": map[string]any{"required": []string{"updateIntervalHours", "updateIntervalAuto"}, "properties": map[string]any{"updateIntervalAuto": map[string]any{"const": true}}}}}
	}
	return schema
}

// The MCP handler validates the complete argument object against the selected tool's
// closed schema before this mapping. Only catalogue parameters enter a URL.
func makeInput(action panelclient.Action, args map[string]json.RawMessage) (panelclient.Input, error) {
	in := panelclient.Input{Params: make(map[string]string)}
	body := map[string]json.RawMessage{}
	for key, raw := range args {
		switch {
		case key == "confirm":
			in.Confirm = string(raw) == "true"
		case slices.Contains(action.Params, key):
			value := string(raw)
			if strings.HasPrefix(value, `"`) {
				if err := json.Unmarshal(raw, &value); err != nil {
					return in, err
				}
			}
			in.Params[key] = value
		default:
			body[key] = raw
		}
	}
	if len(body) != 0 {
		var err error
		in.Body, err = json.Marshal(body)
		return in, err
	}
	return in, nil
}

type toolOutput struct {
	Data      json.RawMessage `json:"data"`
	Error     string          `json:"error,omitempty"`
	RawReport string          `json:"rawReport,omitempty"`
}

func result(data json.RawMessage, err error) *sdk.CallToolResult {
	out := toolOutput{Data: data}
	if err != nil {
		out.Error = err.Error()
		if errors.Is(err, panelclient.ErrAmbiguousResetReport) {
			// A JSON object cannot express competing values for the same key
			// consistently across MCP clients. Keep the original bytes as text.
			out.RawReport = string(data)
			out.Data = nil
		}
	}
	payload, marshalErr := json.Marshal(out)
	if marshalErr != nil {
		r := &sdk.CallToolResult{}
		r.SetError(fmt.Errorf("invalid panel result: %w", marshalErr))
		return r
	}
	return &sdk.CallToolResult{
		IsError:           err != nil,
		Content:           []sdk.Content{&sdk.TextContent{Text: string(payload)}},
		StructuredContent: json.RawMessage(payload),
	}
}
