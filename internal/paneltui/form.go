package paneltui

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"sort"
	"strings"

	"charm.land/bubbles/v2/textinput"
	"github.com/kontsevoye/boxctl/internal/panelclient"
)

type fieldKind int

const (
	param fieldKind = iota
	property
	rawBody
	archiveSource
	archiveDestination
)

type field struct {
	kind       fieldKind
	name       string
	required   bool
	example    json.RawMessage
	input      textinput.Model
	pasteError string
}

func editor(width int, hint string) textinput.Model {
	e := textinput.New()
	e.Prompt = ""
	e.Placeholder = hint
	e.SetWidth(max(1, width-6))
	e.SetVirtualCursor(true)
	return e
}

// Hints describe values accepted by the shared client's parameter contract.
var paramHints = map[string]string{
	"kind":     "proxy or rule",
	"engine":   "mihomo or sing-box",
	"revision": "revision returned by the read operation",
	"index":    "zero-based position in the saved revision",
	"apply":    "save, reload or restart",
	"sort":     "host, type, rule, chains, downloadRate, uploadRate, download, upload, started",
	"order":    "asc or desc",
	"samples":  "1 to 240 snapshots",
	"search":   "case-insensitive search pattern",
}

func fieldsFor(a panelclient.Action, width int, allowPasswordFile bool) []field {
	var fields []field
	add := func(kind fieldKind, name, hint string, required bool, example json.RawMessage) {
		e := editor(width-len(name)-3, hint)
		if secretProperty(name) || (kind == rawBody && acceptsSecrets(a.ID)) {
			e.EchoMode = textinput.EchoPassword
		}
		fields = append(fields, field{kind: kind, name: name, required: required, example: example, input: e})
	}
	for _, name := range a.Params {
		needed := slices.Contains(a.Required, name)
		hint := "optional"
		if needed {
			hint = "required"
		}
		if values := paramHints[name]; values != "" {
			hint = values
		}
		if a.ID == "passkeys.delete" && name == "id" {
			hint = "ID from passkeys.list, or supply a full JSON body"
		}
		add(param, name, hint, needed, nil)
	}
	switch a.ID {
	case "backups.import":
		add(archiveSource, "Local archive to import", "path to backup file", true, nil)
	case "backups.export":
		add(archiveDestination, "Save archive to", "new local file path", true, nil)
	default:
		if len(a.Example) == 0 {
			break
		}
		var props map[string]json.RawMessage
		if json.Unmarshal(a.Example, &props) == nil {
			keys := make([]string, 0, len(props))
			for k := range props {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				if a.ID == "passkeys.delete" && k == "id" {
					continue // The same target is already editable as a parameter.
				}
				hint := string(props[k])
				var str string
				if json.Unmarshal(props[k], &str) == nil && str != "" {
					hint = str
				}
				if k == "password" && allowPasswordFile && os.Getenv("BOXCTL_PASSWORD_FILE") != "" {
					hint = "leave blank to read BOXCTL_PASSWORD_FILE"
				}
				add(property, k, hint, false, props[k])
			}
		}
		add(rawBody, "Full JSON body", "JSON or @file, instead of individual body fields", false, nil)
	}
	if len(fields) > 0 {
		fields[0].input.Focus()
	}
	return fields
}

type request struct {
	in                  panelclient.Input
	source, destination string
}

func collect(a panelclient.Action, fields []field) (request, error) {
	r := request{in: panelclient.Input{Params: make(map[string]string)}}
	props := make(map[string]json.RawMessage)
	var raw string
	for _, f := range fields {
		if f.pasteError != "" {
			return r, fmt.Errorf("%s: %s", f.name, f.pasteError)
		}
		v := f.input.Value()
		if v == "" || (f.kind != rawBody && f.name != "password" && strings.TrimSpace(v) == "") {
			if f.required {
				return r, fmt.Errorf("%s is required", f.name)
			}
			continue
		}
		switch f.kind {
		case param:
			r.in.Params[f.name] = v
		case archiveSource:
			r.source = v
		case archiveDestination:
			r.destination = v
		case rawBody:
			raw = v
		case property:
			if len(f.example) != 0 && f.example[0] == '"' {
				props[f.name], _ = json.Marshal(v)
			} else if json.Valid([]byte(v)) {
				props[f.name] = json.RawMessage(v)
			} else {
				return r, fmt.Errorf("%s needs a JSON value, for example %s", f.name, f.example)
			}
		}
	}
	if a.ID == "passkeys.delete" {
		id := r.in.Params["id"]
		switch {
		case raw != "" && id != "":
			return r, errors.New("clear the id field to use a full JSON body")
		case raw == "" && id == "":
			return r, errors.New("enter a passkey id or a full JSON body")
		case id != "" && len(props) > 0:
			props["id"], _ = json.Marshal(id)
			delete(r.in.Params, "id")
		}
	}
	if raw != "" && len(props) > 0 {
		return r, errors.New("use either individual body fields or a full JSON body")
	}
	switch {
	case strings.HasPrefix(raw, "@"):
		b, err := a.ReadBodyFile(raw[1:], 32<<20)
		if err != nil {
			return r, err
		}
		r.in.Body = b
	case raw != "":
		r.in.Body = json.RawMessage(raw)
	case len(props) > 0:
		r.in.Body, _ = json.Marshal(props)
	}
	if (raw != "" || len(props) > 0) && !json.Valid(r.in.Body) {
		return r, errors.New("invalid JSON body")
	}
	return r, nil
}

func (m *model) usesPasswordFile(id string, in panelclient.Input) bool {
	return !m.local && (id == "passkeys.delete" || id == "setup.initialize") &&
		len(in.Body) == 0 && os.Getenv("BOXCTL_PASSWORD_FILE") != ""
}

func readRegular(path string, limit int64) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, fmt.Errorf("choose a regular file of at most %d MiB", limit>>20)
	}
	f, err := os.Open(path) // #nosec G304 -- an explicit operator-selected local input
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if len(data) == 0 || int64(len(data)) > limit {
		return nil, errors.New("input file is empty or too large")
	}
	return data, nil
}

func saveArchive(path string, raw json.RawMessage) (string, error) {
	var data []byte
	if err := json.Unmarshal(raw, &data); err != nil || len(data) == 0 {
		return "", errors.New("panel returned an invalid backup archive")
	}
	defer clear(data)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600) // #nosec G304 -- operator-selected new file, existing paths are rejected
	if err != nil {
		return "", err
	}
	_, err = f.Write(data)
	closeErr := f.Close()
	if err = errors.Join(err, closeErr); err != nil {
		_ = os.Remove(path)
		return "", err
	}
	return fmt.Sprintf("Saved %d bytes to %s", len(data), path), nil
}

func pretty(raw json.RawMessage) string {
	if raw = bytes.TrimSpace(raw); len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return "Completed."
	}
	return formatJSON(raw)
}

func formatJSON(raw json.RawMessage) string {
	var b bytes.Buffer
	if json.Indent(&b, raw, "", "  ") == nil {
		return b.String()
	}
	return string(raw)
}

const pasteWarning = "Multiline or tabbed paste rejected. Clear with Ctrl+U, then use Full JSON body with @file."

func acceptsSecrets(id string) bool {
	switch id {
	case "setup.initialize", "passkeys.delete", "profiles.create", "profiles.update", "subscriptions.create", "subscriptions.update":
		return true
	}
	return false
}

// Match the API's case-insensitive JSON field decoding. Headers are write-only
// as a whole, including custom header names.
func secretProperty(key string) bool {
	for _, sensitive := range []string{"password", "sourceUrl", "shareLinks", "headers"} {
		if strings.EqualFold(key, sensitive) {
			return true
		}
	}
	return false
}

func reviewBody(raw json.RawMessage) string {
	var props map[string]json.RawMessage
	if json.Unmarshal(raw, &props) != nil {
		return pretty(raw)
	}
	changed := false
	for key := range props {
		if secretProperty(key) {
			props[key] = json.RawMessage(`"[hidden]"`)
			changed = true
		}
	}
	if changed {
		data, _ := json.Marshal(props)
		return pretty(data)
	}
	return pretty(raw)
}
