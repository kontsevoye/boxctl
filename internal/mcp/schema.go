package mcp

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/google/jsonschema-go/jsonschema"
)

func stringField(name, description string) field {
	return field{name: name, schema: map[string]any{"type": "string", "description": description, "minLength": 1}}
}

func enumField(name, description string, values ...string) field {
	return field{name: name, schema: map[string]any{"type": "string", "description": description, "enum": values}}
}

func integerField(name, description string, min, max int) field {
	return field{name: name, schema: map[string]any{"type": "integer", "description": description, "minimum": min, "maximum": max}}
}

func optional(f field) field {
	f.optional = true
	return f
}

func textField(name, description string) field {
	return field{name: name, schema: map[string]any{"type": "string", "description": description}}
}

func boolField(name, description string) field {
	return field{name: name, schema: map[string]any{"type": "boolean", "description": description}}
}

// Reuse the panel DTO for patchable settings and source documents. New fields
// retain their JSON name, type and optionality on both sides of the API.
func documentFields[T any]() []field {
	s, err := jsonschema.For[T](nil)
	if err != nil {
		panic(err)
	}
	fields := make([]field, 0, len(s.Properties))
	for _, name := range s.PropertyOrder {
		fields = append(fields, field{name: name, schema: s.Properties[name], optional: !slices.Contains(s.Required, name)})
	}
	return fields
}

func requiredAlternatives(a, b string) []map[string]any {
	return []map[string]any{{"required": []string{a}}, {"required": []string{b}}}
}

// Ordinary JSON Schema errors can quote the offending instance, including an
// entire profile or header map. Only return names taken from the public schema.
func argumentValidator(schema any) (func(json.RawMessage) (map[string]json.RawMessage, error), error) {
	b, err := json.Marshal(schema)
	if err != nil {
		return nil, err
	}
	var object jsonschema.Schema
	if err := json.Unmarshal(b, &object); err != nil {
		return nil, err
	}
	whole, err := object.Resolve(nil)
	if err != nil {
		return nil, err
	}
	properties := map[string]*jsonschema.Resolved{}
	for name, property := range object.Properties {
		resolved, err := property.Resolve(nil)
		if err != nil {
			return nil, err
		}
		properties[name] = resolved
	}
	return func(raw json.RawMessage) (map[string]json.RawMessage, error) {
		if len(raw) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			raw = json.RawMessage("{}")
		}
		var args map[string]json.RawMessage
		if json.Unmarshal(raw, &args) != nil || args == nil {
			return nil, errors.New("expected an object of tool arguments")
		}
		values := make(map[string]any, len(args))
		for _, name := range object.Required {
			if _, ok := args[name]; !ok {
				return nil, fmt.Errorf("missing required argument %s", name)
			}
		}
		for name, value := range args {
			r, known := properties[name]
			if !known {
				return nil, errors.New("unknown tool argument; see the advertised input schema")
			}
			var v any
			if json.Unmarshal(value, &v) != nil || r.Validate(v) != nil {
				return nil, fmt.Errorf("invalid argument %s; see its input schema", name)
			}
			values[name] = v
		}
		if whole.Validate(values) != nil {
			return nil, errors.New("invalid argument combination; see the tool input schema")
		}
		return args, nil
	}, nil
}
