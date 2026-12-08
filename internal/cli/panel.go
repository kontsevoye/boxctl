package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/kontsevoye/boxctl/internal/panelclient"
)

func executePanel(ctx context.Context, args []string, s Streams) error {
	if len(args) == 0 || args[0] == "--help" || args[0] == "help" {
		_, err := fmt.Fprintln(s.Out, "boxctl panel actions | GROUP ACTION [--help] [--json] [--confirm] [--body-file FILE|-]\nRemote access uses BOXCTL_URL and BOXCTL_PASSWORD_FILE. See docs/cli-parity.md.")
		return err
	}
	if args[0] == "actions" {
		if len(args) != 1 && !slices.Equal(args, []string{"actions", "--json"}) {
			return usage("usage: boxctl panel actions [--json]")
		}
		return json.NewEncoder(s.Out).Encode(panelclient.Actions())
	}
	id := args[0]
	args = args[1:]
	if len(args) > 0 && !strings.Contains(id, ".") && !strings.HasPrefix(args[0], "-") {
		id += "." + args[0]
		args = args[1:]
	}
	a, ok := panelclient.Lookup(id)
	if !ok {
		return usage("unknown panel action %q; run 'boxctl panel actions'", id)
	}
	if len(args) == 1 && (args[0] == "--help" || args[0] == "-h") {
		return json.NewEncoder(s.Out).Encode(a)
	}
	opts := panelclient.Input{Params: map[string]string{}}
	flags := newFlagSet(id, s.Err)
	_ = flags.Bool("json", true, "emit JSON (default)")
	flags.BoolVar(&opts.Confirm, "confirm", false, "confirm the requested operation")
	watch := flags.Bool("watch", false, "stream newline-delimited JSON until interrupted")
	var bodyFile, inputFile, outputFile string
	if len(a.Example) > 0 {
		flags.Func("body-file", "read the request object from a JSON file or - for stdin", func(path string) error {
			if path == "" {
				return errors.New("body file path is empty")
			}
			bodyFile = path
			return nil
		})
	}
	if id == "backups.import" {
		flags.StringVar(&inputFile, "input", "", "read binary backup from file or - for stdin")
	}
	if id == "backups.export" {
		flags.Func("output", "write binary backup to a new owner-only file", func(value string) error {
			if strings.TrimSpace(value) == "" {
				return errors.New("backup output path is empty")
			}
			outputFile = value
			return nil
		})
	}
	for _, key := range a.Params {
		flags.Func(key, "action parameter", func(value string) error { opts.Params[key] = value; return nil })
	}
	if err := parse(flags, args); err != nil {
		return err
	}
	if *watch && !a.Stream {
		return usage("%s does not stream", id)
	}
	if *watch && opts.Params["samples"] != "" {
		return usage("--samples selects a finite observation; omit it with --watch")
	}
	if bodyFile != "" {
		var body []byte
		var err error
		if bodyFile == "-" {
			body, err = readPanelInput(bodyFile, s.In, 1<<20)
		} else {
			body, err = a.ReadBodyFile(bodyFile, 1<<20)
		}
		if err != nil {
			return err
		}
		if len(body) == 0 {
			return usage("empty JSON request body")
		}
		opts.Body = body
	}
	if inputFile != "" {
		b, err := readPanelInput(inputFile, s.In, panelclient.MaxBackup)
		if err != nil {
			return err
		}
		opts.Binary = b
		if inputFile != "-" && opts.Params["filename"] == "" {
			opts.Params["filename"] = filepath.Base(inputFile)
		}
	}
	if err := a.Validate(opts); err != nil {
		return usage("%s", err)
	}
	var c *panelclient.Client
	var err error
	if strings.HasPrefix(id, "setup.") || id == "auth.passkey" || id == "passkeys.register" {
		c, err = panelclient.New(os.Getenv("BOXCTL_URL"))
	} else {
		c, err = panelclient.FromEnv(ctx)
	}
	if err != nil {
		return err
	}
	encode := func(raw json.RawMessage) error { return json.NewEncoder(s.Out).Encode(raw) }
	if *watch {
		err = c.Watch(ctx, id, opts, encode)
		if errors.Is(err, context.Canceled) && ctx.Err() != nil {
			return nil //nolint:nilerr // Interactive stream was stopped by its caller.
		}
	} else {
		var raw json.RawMessage
		raw, err = c.Run(ctx, id, opts)
		if len(raw) > 0 {
			if outputFile != "" {
				var archive []byte
				if e := json.Unmarshal(raw, &archive); e != nil {
					return e
				}
				if e := writeBackup(outputFile, archive); e != nil {
					return e
				}
				raw, _ = json.Marshal(map[string]any{"file": outputFile, "bytes": len(archive)})
			}
			if e := encode(raw); e != nil {
				return e
			}
		}
	}
	var badInput *panelclient.InputError
	if errors.As(err, &badInput) {
		return usage("%s", badInput)
	}
	return err
}

func readPanelInput(name string, stdin io.Reader, limit int64) ([]byte, error) {
	r := stdin
	if name != "-" {
		f, err := os.Open(name) // #nosec G304 -- local command-line input file.
		if err != nil {
			return nil, err
		}
		defer f.Close()
		r = f
	}
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if int64(len(b)) > limit {
		return nil, usage("input exceeds %d bytes", limit)
	}
	return b, err
}

func writeBackup(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600) // #nosec G304 -- caller-selected new backup destination, exclusive and private.
	if err != nil {
		return err
	}
	_, writeErr := f.Write(data)
	err = errors.Join(writeErr, f.Close())
	if err != nil {
		_ = os.Remove(path)
	}
	return err
}
