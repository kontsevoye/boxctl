package panelclient

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"
)

type batchItem struct {
	name   string
	action string
	input  Input
}
type batchResult struct {
	Name  string          `json:"name"`
	Data  json.RawMessage `json:"data,omitempty"`
	Error string          `json:"error,omitempty"`
}

func (c *Client) batch(ctx context.Context, a Action, in Input) (json.RawMessage, error) {
	var work []batchItem
	if a.ID == "providers.update-all" {
		data, err := c.Run(ctx, "providers.list", in)
		if err != nil {
			return nil, err
		}
		rows, err := records(data)
		if err != nil {
			return nil, err
		}
		slices.SortStableFunc(rows, func(a, b record) int {
			ta, _ := time.Parse(time.RFC3339Nano, a.str("updatedAt"))
			tb, _ := time.Parse(time.RFC3339Nano, b.str("updatedAt"))
			return cmp.Or(ta.Compare(tb), strings.Compare(a.str("name"), b.str("name")))
		})
		seen := map[string]bool{}
		for _, r := range rows {
			name := r.str("name")
			if !strings.EqualFold(r.str("vehicleType"), "http") || seen[name] {
				continue
			}
			seen[name] = true
			work = append(work, batchItem{name, "providers.update", Input{Params: map[string]string{"name": name, "kind": in.Params["kind"]}}})
		}
	} else {
		data, err := c.Run(ctx, "groups.list", in)
		if err != nil {
			return nil, err
		}
		rows, err := records(data)
		if err != nil {
			return nil, err
		}
		if len(rows) == 0 && in.Params["group"] != "" {
			return nil, &HTTPError{404, "not_found", "No matching group"}
		}
		seen := map[[2]string]bool{}
		for _, g := range rows {
			var options []record
			if raw := g["options"]; len(raw) > 0 {
				if err = json.Unmarshal(raw, &options); err != nil {
					return nil, err
				}
			}
			for _, o := range options {
				name, provider := o.str("name"), o.str("provider")
				key := [2]string{provider, name}
				if seen[key] {
					continue
				}
				seen[key] = true
				probe := map[string]any{"proxy": name, "url": "https://www.gstatic.com/generate_204", "timeoutMs": 5000}
				if provider != "" {
					probe["provider"] = provider
				}
				body, _ := json.Marshal(probe)
				work = append(work, batchItem{name, "proxies.delay", Input{Body: body}})
			}
		}
	}
	// Keep output in discovery order even if concurrent probes finish out of order.
	results := make([]batchResult, len(work))
	indices := make(chan int)
	var wg sync.WaitGroup
	for range min(6, len(work)) {
		wg.Go(func() {
			for i := range indices {
				item := work[i]
				result := batchResult{Name: item.name}
				data, err := c.Run(ctx, item.action, item.input)
				if err != nil {
					result.Error = err.Error()
				} else {
					result.Data = data
				}
				results[i] = result
			}
		})
	}
	for i := range work {
		indices <- i
	}
	close(indices)
	wg.Wait()
	data, err := json.Marshal(results)
	if err != nil {
		return nil, err
	}
	for _, r := range results {
		if r.Error != "" {
			return data, errors.New("one or more batch actions failed")
		}
	}
	return data, nil
}
