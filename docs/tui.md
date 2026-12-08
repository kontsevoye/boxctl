# Terminal panel

Run `boxctl tui` in a terminal to operate a remote panel. Set `BOXCTL_URL` to the panel origin and `BOXCTL_PASSWORD_FILE` to a regular file containing the administrator password, readable only by its owner. The URL can use HTTPS or a loopback HTTP address for an SSH tunnel. For a private certificate authority, set `BOXCTL_CA_FILE` to its PEM file.

```sh
export BOXCTL_URL=https://panel.example.org
export BOXCTL_PASSWORD_FILE="$HOME/.config/boxctl/admin-password"
boxctl tui
```

With the password file unset, the TUI opens first-run setup status and offers `setup.initialize` and `auth.passkey`. After creating the administrator, set the password file and reopen the TUI for full access. Open `auth.passkey` or `passkeys.register` to get the panel link for sign-in or enrollment. Complete the authenticator prompt in the browser on that origin. Use `passkeys.list` and `passkeys.delete` in the terminal to manage existing credentials.

## Navigation

| Screen | Keys | Action |
| --- | --- | --- |
| Status | `[`, `]` | Jump between status fields, including core health, resources, pending changes and warnings |
| Status or result | ↑/↓ or `k`/`j`, PgUp/PgDn, Home/End | Scroll through the response |
| Status or result | `/` | Show only output lines containing the text |
| Status or result | `a` or Esc | Return to the action list |
| Actions | `/`, type, Enter | Filter by action ID, description or route |
| Actions | ↑/↓, PgUp/PgDn, Home/End, Enter | Select and open an action |
| Actions | Esc, `s` | Clear the action filter, or open status |
| Form | Tab/Shift+Tab or ↓/↑ | Move between fields and the submit button |
| Form | Enter, Ctrl+S | Move to the next field or activate the button. Ctrl+S submits from any field |
| Review | PgUp/PgDn, Enter, Esc | Inspect the request, send it, or cancel |
| Result | `e`, `r` | Edit the original fields, or refresh a read operation |
| Stream-capable result | `w` | Start or pause the live stream |
| Actions or result | `q` | Quit |
| Any screen | Ctrl+C | Quit and cancel outstanding local work |

While typing in a filter, Enter or Esc returns to navigation with the filter applied. To replace a filter, press `/`, Ctrl+U and type the new text. The action list retains its filter and selection when you return from a result.

## Requests and results

The action list comes from the same catalog as the remote CLI. Required parameters carry an asterisk. JSON body fields show examples as placeholders. Only values you enter are sent. The **Full JSON body** field also accepts a complete JSON object or `@path/to/request.json`. For multiline or tab-indented content, use `@file`. Single-line form editors reject a paste containing line breaks or tabs. Edit the affected field or clear it with Ctrl+U before submitting. When Ctrl+V reads the clipboard, the form holds focus until the read finishes. Esc cancels the form. Use the full JSON body for explicit empty strings, nested settings and engine-specific rules. For example, to edit one configuration rule, read `rules.configured` first and enter the returned revision and zero-based rule index into `rules.update`.

For a filtered connections view, open `connections.current`, enter a site or client filter, and press Ctrl+S. Use `w` on the result to follow the filtered snapshots. `connections.closed` shows the recent closures returned by the panel. The sample count controls how many snapshots the client observes before displaying the last one. Dashboard and connection streams replace the displayed snapshot. Log streams show the most recent 200 events, newest first. Leaving a watch cancels the subscription.

Writes open a review showing the method, route and supplied values. Destructive actions require the **exact action ID** followed by Enter. `connections.close` takes one core connection ID. `connections.close-all` closes the active core's connections. `connections.reset-router` also resets router-wide conntrack and has its own confirmation.

A failure clears the line filter and displays the error and all returned details. Passwords, write-only source URLs, share links and subscription headers are masked in secret-bearing editors and request reviews. After an interrupted mutation, inspect the current panel state before retrying.

A confirmed router reset reports `status`, `core`, `conntrack` and `offload`. The summary keeps all three component outcomes visible while you filter a successful response. Partial and failed resets show the summary and the full, unfiltered response. The example below shows that the core closed its connections and the kernel acknowledged the conntrack flush, but retiring the offloaded forwarding state failed.

```json
{"status":"partial","core":"closed","conntrack":"flushed","offload":"failed"}
```

The `offload` field reports `retired` when the panel verifies retirement, or `none` when it finds no flowtable to retire. A failed retirement prevents a complete result. Clients can immediately establish new connections after a reset.

For `backups.export`, enter a new local destination. The TUI saves the binary archive with owner-only permissions and rejects existing paths. For `backups.import`, select a local archive, inspect the destination panel and type the action ID to restore it. After logout, session expiry or a restore that revokes the session, the result stays on screen. Press `a` for the public actions or reopen the TUI to sign in again.

## Local verification

From a checkout with the frontend built, run the model tests and the PTY interaction test.

```sh
go test ./internal/paneltui
go test -run 'UnderPTY$' ./cmd/boxctl
```

The PTY tests start the normal CLI entry point in a child process, send terminal keystrokes, read the rendered screen and check the resulting HTTP requests. They cover first-run initialization, password handling, streaming, filters, confirmation, multiline input, logout and session expiry against loopback fixtures.
