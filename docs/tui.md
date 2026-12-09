# Terminal panel

On OpenWrt, sign in over SSH as root and run `boxctl tui`. The TUI connects to the running manager through its private Unix socket. It uses the router account for access and picks up browser links from the running panel. No environment variables or private CA setup are needed. The installed manager creates the PATH entry when it starts, including after a raw binary update. Reopen the TUI after initializing the panel password on a fresh install.

For remote access, set `BOXCTL_URL` to the panel origin and `BOXCTL_PASSWORD_FILE` to a regular file containing the administrator password, readable only by its owner. The URL can use HTTPS or a loopback HTTP address for an SSH tunnel. For a private certificate authority, set `BOXCTL_CA_FILE` to its PEM file.

```sh
export BOXCTL_URL=https://panel.example.org
export BOXCTL_PASSWORD_FILE="$HOME/.config/boxctl/admin-password"
boxctl tui
```

A fresh panel opens on setup status. With `BOXCTL_PASSWORD_FILE` set, open `setup.initialize`, leave the password blank, press Ctrl+S and confirm the action ID. The panel client reads the file again when you confirm. Without a file, enter a password or supply a full JSON request. Reopen the TUI with the administrator password file to sign in. An initialized panel rejects an incorrect password.

Open `auth.passkey` or `passkeys.register` to get the panel link for browser sign-in or enrollment. To remove a credential, copy its ID from `passkeys.list` into `passkeys.delete`. Leave the password blank to use the configured file, or enter a password in the masked field. You can also leave both fields blank and supply a complete JSON object containing `id` and `password`. For both setup and passkey removal, an `@file` containing the JSON request must be an owner-private regular file (mode 0600 or 0400).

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

The action list comes from the same catalog as the remote CLI. Required parameters carry an asterisk. JSON body fields show examples as placeholders. Examples remain placeholders until you enter a value. The **Full JSON body** field also accepts a complete JSON object or `@path/to/request.json`. For multiline or tab-indented content, use `@file`. Single-line form editors reject a paste containing line breaks or tabs. Edit the affected field or clear it with Ctrl+U before submitting. When Ctrl+V reads the clipboard, the form holds focus until the read finishes. Esc cancels the form. Use the full JSON body for explicit empty strings, nested settings and engine-specific rules. For example, to edit one configuration rule, read `rules.configured` first and enter the returned revision and zero-based rule index into `rules.update`.

For a filtered connections view, open `connections.current`, enter a site or client filter, and press Ctrl+S. Use `w` on the result to follow the filtered snapshots. `connections.closed` shows the recent closures returned by the panel. The sample count controls how many snapshots the client observes before displaying the last one. Dashboard and connection streams replace the displayed snapshot. Log streams show the most recent 200 events, newest first. Leaving a watch cancels the subscription.

Writes open a review showing the method, route and supplied values. Destructive actions require the **exact action ID** followed by Enter. `connections.close` takes one core connection ID. `connections.close-all` closes the active core's connections. `connections.reset-router` also resets router-wide conntrack and has its own confirmation.

A failure clears the line filter and displays the error and all returned details. Passwords, write-only source URLs, share links and subscription headers are masked in secret-bearing editors and request reviews. After an interrupted mutation, inspect the current panel state before retrying.

A confirmed router reset reports `status`, `core`, `conntrack` and `offload`. The summary keeps all three component outcomes visible while you filter a successful response. The TUI shows success only for `status: complete`, `core: closed`, `conntrack: flushed` and an explicit `offload: retired` or `offload: none`. Partial, failed, incomplete and contradictory reports show the error and the full, unfiltered response. A legacy panel that omits an outcome shows that component as **unreported**. Duplicate fields and case variants such as `offload` and `OFFLOAD` appear as **ambiguous**. An invalid or unknown value also leaves the reset unconfirmed. Reviewing a report sends no further request. The example below shows that the core closed its connections and the kernel acknowledged the conntrack flush, but retiring the offloaded forwarding state failed.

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
