package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/kontsevoye/boxctl/internal/panelclient"
)

func TestDocumentedCatalogue(t *testing.T) {
	doc, err := os.ReadFile("../../docs/mcp.md")
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, spec := range inventory() {
		name := strings.NewReplacer(".", "_", "-", "_").Replace(spec.action)
		if names[name] || !strings.Contains(string(doc), "`"+name+"`") {
			t.Errorf("duplicate or undocumented tool %s", name)
		}
		names[name] = true
		a, ok := panelclient.Lookup(spec.action)
		if !ok {
			t.Fatalf("missing action %s", spec.action)
		}
		fields := map[string]bool{}
		for _, f := range spec.fields {
			fields[f.name] = !f.optional
		}
		for _, key := range a.Required {
			if !fields[key] {
				t.Errorf("%s requires %q in catalogue but not MCP", name, key)
			}
		}
		for _, key := range a.Params {
			if _, ok := fields[key]; !ok && (a.ID != "backups.import" || key != "filename") {
				t.Errorf("%s missing catalogue parameter %s", name, key)
			}
		}
		if len(a.Example) > 0 {
			var body map[string]json.RawMessage
			if err := json.Unmarshal(a.Example, &body); err != nil {
				t.Fatal(err)
			}
			for k := range body {
				if k == "password" && (a.ID == "setup.initialize" || a.ID == "passkeys.delete") {
					if _, ok := fields[k]; ok {
						t.Errorf("%s exposes its host-supplied password", name)
					}
					continue
				}
				if _, ok := fields[k]; !ok {
					t.Errorf("%s missing field %s from CLI body example", name, k)
				}
			}
		}
	}
	for _, a := range panelclient.Actions() {
		name := strings.NewReplacer(".", "_", "-", "_").Replace(a.ID)
		if !names[name] {
			t.Errorf("unaccounted catalogue action: %s", a.ID)
		}
	}
}

type recordedCall struct {
	id    string
	input panelclient.Input
}
type recordRunner struct{ calls chan recordedCall }

func (r recordRunner) Run(_ context.Context, id string, in panelclient.Input) (json.RawMessage, error) {
	r.calls <- recordedCall{id, in}
	if id == "connections.reset-router" {
		return json.RawMessage(`{"status":"partial","core":"closed","conntrack":"failed","offload":"retired"}`), errors.New("router reset partially completed")
	}
	return nil, nil
}

func TestConnectionActionsAndPartialResult(t *testing.T) {
	client := recordRunner{make(chan recordedCall, 1)}
	server, err := newServer(client, false)
	if err != nil {
		t.Fatal(err)
	}
	serverTransport, clientTransport := sdk.NewInMemoryTransports()
	serverSession, err := server.Connect(t.Context(), serverTransport, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = serverSession.Close() }()
	protocolClient := sdk.NewClient(&sdk.Implementation{Name: "fixture", Version: "test"}, nil)
	session, err := protocolClient.Connect(t.Context(), clientTransport, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = session.Close() }()
	for _, tc := range []struct {
		name, id string
		args     map[string]any
		partial  bool
	}{
		{"boxctl_connections_close", "connections.close", map[string]any{"id": "one", "confirm": true}, false},
		{"boxctl_connections_close_all", "connections.close-all", map[string]any{"confirm": true}, false},
		{"boxctl_connections_reset_router", "connections.reset-router", map[string]any{"confirm": true}, true},
	} {
		result, err := session.CallTool(t.Context(), &sdk.CallToolParams{Name: tc.name, Arguments: tc.args})
		if err != nil {
			t.Fatal(err)
		}
		if result.IsError != tc.partial {
			t.Fatalf("%s isError=%t", tc.name, result.IsError)
		}
		var call recordedCall
		select {
		case call = <-client.calls:
		default:
			t.Fatal("missing catalogue call")
		}
		if call.id != tc.id || !call.input.Confirm || tc.id == "connections.close" && call.input.Params["id"] != "one" {
			t.Fatalf("wrong dispatch %+v", call)
		}
		if tc.partial {
			data, err := json.Marshal(result.StructuredContent)
			if err != nil || !strings.Contains(string(data), `"status":"partial"`) || !strings.Contains(string(data), `"conntrack":"failed"`) || !strings.Contains(string(data), `"offload":"retired"`) {
				t.Fatalf("lost component outcome: %s (%v)", data, err)
			}
			if !strings.Contains(result.Content[0].(*sdk.TextContent).Text, "partially completed") {
				t.Fatal("missing error in text fallback")
			}
		}
	}
}

func TestMetadataOnlySourceUpdates(t *testing.T) {
	for _, spec := range inventory() {
		var raw json.RawMessage
		switch spec.action {
		case "profiles.update":
			raw = json.RawMessage(`{"id":"mihomo:sample","sourceEnabled":false}`)
		case "subscriptions.update":
			raw = json.RawMessage(`{"id":"sample","updateIntervalHours":24,"updateIntervalAuto":false}`)
		default:
			continue
		}
		validate, err := argumentValidator(inputSchema(spec, false))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := validate(raw); err != nil {
			t.Fatalf("%s metadata patch: %v", spec.action, err)
		}
	}
}
