package panelclient

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
)

func (c *Client) observe(ctx context.Context, a Action, in Input) (json.RawMessage, error) {
	count := 1
	if v := in.Params["samples"]; v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 240 {
			return nil, invalid("samples must be 1..240")
		}
		count = n
	}
	var last json.RawMessage
	done := errors.New("observation complete")
	err := c.Watch(ctx, a.ID, in, func(data json.RawMessage) error {
		last = data
		count--
		if count == 0 {
			return done
		}
		return nil
	})
	if errors.Is(err, done) {
		return last, nil
	}
	return nil, err
}

// Watch emits one JSON value for each selected event until cancelled.
// Connection values contain the whole filtered snapshot; log values are single entries.
func (c *Client) Watch(ctx context.Context, id string, in Input, emit func(json.RawMessage) error) error {
	a, ok := Lookup(id)
	if !ok || !a.Stream {
		return invalid("action %q cannot stream", id)
	}
	if err := a.Validate(in); err != nil {
		return err
	}
	path := a.Path + "/stream"
	event := "dashboard"
	if strings.HasPrefix(id, "connections.") {
		path = a.Path
		event = "connections"
	}
	if strings.HasPrefix(id, "logs.") {
		path = queryPath(path, in.Params, "level", "limit")
		event = "log"
	}
	res, err := c.request(ctx, "GET", path, Input{}, http.Header{"Accept": []string{"text/event-stream"}})
	if err != nil {
		return err
	}
	defer res.Body.Close()
	media, _, _ := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if media != "text/event-stream" {
		return errors.New("panel did not return an event stream")
	}
	scanner := bufio.NewScanner(res.Body)
	scanner.Buffer(make([]byte, 16<<10), MaxBackup)
	var name string
	var data strings.Builder
	match := matcher(in.Params["search"])
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			if name == event && data.Len() > 0 {
				raw := json.RawMessage(data.String())
				if !json.Valid(raw) {
					return errors.New("invalid JSON in panel event")
				}
				if event == "connections" {
					raw, err = connectionView(id, in.Params, raw)
					if err != nil {
						return err
					}
				}
				if event == "log" && in.Params["component"] != "" {
					var entry record
					if err := json.Unmarshal(raw, &entry); err != nil {
						return err
					}
					component := entry.str("component")
					if component == "" {
						component = "system"
					}
					if !strings.EqualFold(component, in.Params["component"]) {
						name = ""
						data.Reset()
						continue
					}
				}
				if event != "log" || match(string(raw)) {
					if err := emit(raw); err != nil {
						return err
					}
				}
			}
			name = ""
			data.Reset()
			continue
		}
		key, value, _ := strings.Cut(line, ":")
		value = strings.TrimPrefix(value, " ")
		switch key {
		case "event":
			name = value
		case "data":
			if data.Len()+len(value) > MaxBackup {
				return errors.New("panel event exceeds size limit")
			}
			if data.Len() > 0 {
				data.WriteByte('\n')
			}
			data.WriteString(value)
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	return io.ErrUnexpectedEOF
}
