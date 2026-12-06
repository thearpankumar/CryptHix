# CryptHix for VS Code

A TypeScript extension for the CryptHix daemon (backlog A5). It talks to the daemon's local API
(JSON on the user socket, each message behind a 4-byte big-endian length, `/run/crypthix/api.sock`
by default) and shows:

- the lock state and the hardening mode (M-13), in the status bar and the status view;
- the pending prompts, with Approve once, Approve always and Deny, and a notice when a new one appears;
- the standing approvals, with Take back;
- the blocked-access feed: what each agent was denied (polled every few seconds, with the program that asked) and the denial
  summaries of the log (read when the view is opened or refreshed, since the log walks the whole chain);
- an editor for agent profiles;
- "Rotate now";
- two rollback buttons for after an attack (U3): "list what a rollback would put back" types `crypthix rollback --dry-run`, and "roll back" types `crypthix rollback`, which shows the list, asks you to type y and then asks for presence;
- an incident view (A15): the incidents of the log, each opening to its timeline by entry number, the programs of its tree by hash and the actions the log shows, with one button for each action on an open incident (list what a rollback would put back, roll back, rotate, take back the approvals of the incident's program, lift the freeze of the program's tree or of the whole vault, close and write the report). Each button types `crypthix incident <action> <n>`; the command line asks for presence.

## What it never does (M-26)

The extension never sends an answer to a prompt and never holds or asks for the passphrase.
Approve, Deny and Take back open a terminal and type `crypthix approve <id> once|always|deny` or
`crypthix revoke <n>` without pressing Enter, in a trusted workspace only: the user checks the line and runs it, and the daemon accepts the answer only from
the installed `crypthix` on a terminal of the user (`crypthixd::admin::is_approver`). The profile
editor writes a proposed `[[agent]]` table to a file only the user can read and types
`crypthix agent add '<file>'`; that command shows the table, asks for presence and puts it in the
policy, the log and the policy hash. The API client names only `status`, `log`, `prompts`,
`agent_feed`, `mount_status`, `rules`, `rotate`, `incident_list` and `incident_show`; every other method cannot be sent from this code, closing an incident included. `rotate`
is sent after a confirmation, as any process of the same user can send it.
The rollback buttons only type: the extension sends no `rollback` request, the dry run changes nothing, and the real
command is the command line showing the list, asking the user to type y and then asking for presence (the passphrase or polkit) for that rollback before it changes anything.
The incident buttons only type too: the extension reads the list and one incident, sends no request that changes anything for an incident, and shows the buttons for an open incident only.

`crypthix` is looked up on the terminal's PATH. What the extension cannot stop: every extension in the editor shares one process and one user. Another
extension can call the same API socket and can type into a terminal. Answers still need what the
docs require (presence for an always answer, a terminal and the installed command for any answer).
See R-70 in the threat model.

## Safety of what it reads

- Each answer is cut off by its length header at 64 KiB before any of it is parsed, and the whole
  exchange has a deadline, so a daemon that is silent or trickles bytes cannot hold it.
- Daemon text (paths, program names) is untrusted: control and direction characters become `?`
  and long text is cut before it is shown. There is no webview, so no HTML is built from it.
- Nothing is evaluated. There is no network code and no telemetry.
- Setting `crypthix.socketPath` is read from machine settings only, so a workspace cannot point
  the extension at another socket.

## Build and test

```
npm ci --ignore-scripts
npx tsc --noEmit -p .
npm test
npm run bench        # the status view refreshes in under 50 ms against a fake daemon; measured 2026-12-06: median 2.5 ms, worst 3.5 ms, met
cargo xtask ci vscode  # the same three steps, from the repository root
```

The tests use Node's built-in runner on the pure modules (protocol client against a fake socket
server, view models, command text, and the refresh logic in `src/controller.ts`, which does not import the editor). There is no extension host test, no bundler and no packaging
tool; npm runs only here and always with `--ignore-scripts`.

## Development dependencies

No runtime dependency: the extension uses Node and the editor's own API. All three are development
dependencies, pinned to an exact version, with the lockfile (and its integrity hashes) committed.

- `typescript` compiles the code to JavaScript and checks the types (`tsc`). Apache-2.0.
- `@types/vscode` holds the types of the editor API, so the code is checked against the version
  the extension supports (`engines.vscode`). MIT.
- `@types/node` holds the types of Node's built-in modules (`node:net`, `node:test`, ...).
  MIT; its only dependency is `undici-types`.
