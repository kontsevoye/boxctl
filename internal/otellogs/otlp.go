package otellogs

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/kontsevoye/boxctl/internal/eventlog"
)

func newClient() *http.Client {
	return &http.Client{
		Transport:     &http.Transport{IdleConnTimeout: 30 * time.Second, MaxResponseHeaderBytes: 16384},
		Timeout:       4 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func severity(level string) int {
	switch strings.ToLower(level) {
	case "debug":
		return 5
	case "info":
		return 9
	case "warn":
		return 13
	case "error":
		return 17
	}
	return 0
}

type value struct {
	Text string `json:"stringValue"`
}
type attribute struct {
	Key   string `json:"key"`
	Value value  `json:"value"`
}
type record struct {
	Timestamp  string      `json:"timeUnixNano"`
	Level      string      `json:"severityText"`
	Number     int         `json:"severityNumber"`
	Body       value       `json:"body"`
	Attributes []attribute `json:"attributes"`
}

func encode(e eventlog.Entry, source string) record {
	r := record{Timestamp: strconv.FormatInt(e.Timestamp.UnixNano(), 10), Level: strings.ToUpper(e.Level), Number: severity(e.Level), Body: value{e.Message}, Attributes: []attribute{{"boxctl.source", value{source}}}}
	if len(r.Body.Text) > 4096 {
		end := 4096
		for !utf8.RuneStart(r.Body.Text[end]) {
			end--
		}
		r.Body.Text = r.Body.Text[:end] + "…"
	}
	if e.Component != "" {
		r.Attributes = append(r.Attributes, attribute{"boxctl.component", value{e.Component}})
	}
	if len(e.Fields) > 0 {
		if b, err := json.Marshal(e.Fields); err == nil && len(b) <= 4096 {
			r.Attributes = append(r.Attributes, attribute{"boxctl.fields", value{string(b)}})
		}
	}
	return r
}

// Encode OTLP JSON directly to avoid a gRPC dependency in the router binary.
func send(ctx context.Context, client *http.Client, c config, batch []record) (uint64, string) {
	if len(batch) == 0 {
		return 0, ""
	}
	payload, _ := json.Marshal(map[string]any{"resourceLogs": []any{map[string]any{
		"resource":  map[string]any{"attributes": []attribute{{"service.name", value{"boxctl"}}}},
		"scopeLogs": []any{map[string]any{"scope": map[string]string{"name": "boxctl"}, "logRecords": batch}},
	}}})
	n, reason, retry := post(ctx, client, c, payload, uint64(len(batch)))
	if retry {
		select {
		case <-ctx.Done():
			return 0, "cancelled"
		case <-time.After(time.Second):
		}
		n, reason, _ = post(ctx, client, c, payload, uint64(len(batch)))
	}
	return n, reason
}

func post(ctx context.Context, client *http.Client, c config, payload []byte, count uint64) (uint64, string, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Endpoint, bytes.NewReader(payload))
	if err != nil {
		return 0, "invalid_config", false
	}
	req.Header.Set("Content-Type", "application/json")
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, "network", true
	}
	defer resp.Body.Close()
	if code := resp.StatusCode; code != 200 {
		return 0, "HTTP " + strconv.Itoa(code), code == 429 || code == 502 || code == 503 || code == 504
	}
	var result struct {
		Partial struct {
			Rejected json.Number `json:"rejectedLogRecords"`
		} `json:"partialSuccess"`
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 16385))
	if err != nil || len(b) > 16384 || json.Unmarshal(b, &result) != nil || !bytes.HasPrefix(bytes.TrimSpace(b), []byte("{")) {
		return 0, "invalid_response", false
	}
	if result.Partial.Rejected != "" {
		n, err := strconv.ParseUint(result.Partial.Rejected.String(), 10, 64)
		if err != nil || n > count {
			return 0, "invalid_response", false
		}
		if n > 0 {
			return count - n, "partial_success", false
		}
	}
	return count, "", false
}
