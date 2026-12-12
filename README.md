# @vibecontrols/vibe-plugin-desk

The desk meta plugin for [VibeControls](https://vibecontrols.com). It lets a BotManor Steward or a FluidGrids workflow use a desk (a browser or a desktop) through the VibeControls agent, and keeps the person who owns the machine in control.

The meta does not drive a screen itself. Desk providers do the work, and the meta routes each action to one of them:

| Provider                                 | Package                                  | Status                                                                        |
| ---------------------------------------- | ---------------------------------------- | ----------------------------------------------------------------------------- |
| Managed browser (Playwright)             | `@vibecontrols/vibe-plugin-desk-browser` | available, opt-in                                                             |
| Linux desktop (Xvfb + xdotool)           | `@vibecontrols/vibe-plugin-desk-x11`     | available, opt-in                                                             |
| macOS (Accessibility + ScreenCaptureKit) | `@vibecontrols/vibe-plugin-desk-macos`   | available, opt-in (helper signed with Developer ID and notarised, BOFF-18070) |
| Windows (UI Automation + screen capture) | `@vibecontrols/vibe-plugin-desk-windows` | available, opt-in (checked on a real Windows Server 2025 desktop, BOFF-16566) |

No provider is installed by default. Each one is installed on purpose.

## What the meta enforces

Every provider is wrapped in the desk guard from `@vibecontrols/plugin-sdk/desk`, so these rules hold for every provider:

- **Remote control is off by default.** Nothing runs until the machine's owner turns it on.
- **Kill switch.** When it is on, every action is refused at once.
- **Fencing.** Each desk remembers the highest fencing token it has seen. A lower token is refused with `STALE_FENCING_TOKEN`. When a person takes over, the fence is raised, so the Steward cannot act again until it gets a new lease. Fences survive a provider reload.
- **Idempotency.** A repeated `idempotencyKey` returns the stored result and does not act twice.
- **Workspace folder.** `read_file`, `write_file` and `shell` stay inside one folder, after symlinks are resolved.
- **Timeouts.** An action that overruns returns `TIMEOUT` and is aborted.
- **Untrusted output.** Every result is marked `provenance: "UNTRUSTED"`, whatever the provider says.
- **Audit without payloads.** Each decision is audited (provider, desk, action type, outcome). Typed text, file content, commands and screenshots are never audited.

## Configuration

Set these with `vibe config --set <key>=<value>`, for example `vibe config --set desk.remote-control=on`:

| Key                     | Default                             | Meaning                                                        |
| ----------------------- | ----------------------------------- | -------------------------------------------------------------- |
| `desk.remote-control`   | off                                 | `on` allows a Steward to act on this machine                   |
| `desk.kill-switch`      | off                                 | `on` refuses every action immediately                          |
| `desk.workspace-folder` | `<profile data dir>/desk-workspace` | The only folder file and shell actions may use. Read at start. |
| `desk.default-provider` | the elected provider                | The provider used when a request names none                    |
| `desk.allow-shell`      | the person's approval decides       | `off` refuses every shell and file-write step of a script      |

## Own-machine safety

When BotManor drives this machine over the agent bridge (`desk.act`, `desk.fence` and `desk.health` commands), every action goes through the `desk` / `remote` service. While `desk.remote-control` is off it refuses every action (`LOCAL_CONSENT_OFF`) before it records, logs or shows anything. On top of that switch, the service enforces:

- **Local consent.** A Steward acts only after the person at the machine approved it, for the grant it asked with. A request from a Steward that is not approved, or whose grant id or version changed, is refused with `LOCAL_CONSENT_OFF` and listed as waiting. Nothing that arrives over the bridge can approve anything. A Steward's name and apps may not hold control or text-reordering characters (the request is refused), and the CLI prints everything a Steward sent with such characters shown as `?`. `vibe desk status` shows each waiting request with a digest of what it asks for and suggests `vibe desk consent approve <id> --request <digest>`; with `--request`, the approval is refused if the request changed after the person looked (`409` over HTTP). Consent and the one-Steward rule are checked again right before an action starts, and the indicator shows the name the person approved, not the name in the request.
- **Shell commands.** An approval for apps does not let a Steward run commands. `shell` is refused (`LOCAL_CONSENT_OFF`, audited as `desk.shell.refused`) unless the person approved the Steward with `--allow-shell` (`allowShell: true` over HTTP). `read_file` and `write_file` stay confined to the workspace folder and need no extra approval.
- **App allow list.** On a desktop desk, the app an action targets and the app in front must both be among the apps the person approved for that Steward. Otherwise the action is refused (`LOCAL_CONSENT_OFF`) and audited as `desk.app.refused`. The Steward is told only that the app in front (or the app at its target) is not on its allow list; the app's name goes to the local log and the audit event, not to the Steward. The provider then gets the approved apps as the action's app scope and holds the list where the meta cannot see: a point, ref or window target must land in an approved app's window, the app in front is checked again after a click or focus and before every keystroke, a snapshot leaves out every element and window of other apps (covered windows included), and a screenshot blacks out everything other apps draw. Those refusals are audited as `desk.app.refused` with `by: "provider"`. A provider that cannot hold a scope runs only the actions whose input goes to the app in front (`focus_window`, `key` and `type` without a target); anything else is refused with `DESK_OFFLINE` and audited as `desk.provider.outdated`, because the provider plugin needs an update. The app scope covers the Steward's actions over the bridge. The live view stream is for the people watching in BotManor and is not filtered by it. A provider that cannot report the app in front gets no actions, except file and shell actions confined to the workspace folder. The managed browser desk is exempt: it is the one app.
- **System shortcuts.** Some key combinations never reach the app in front: the operating system or the window manager handles them first, and one of them can open or switch to an app outside the allow list. On a desktop desk the meta refuses a `key` action that contains one, with `LOCAL_CONSENT_OFF`, and audits it as `desk.key.refused` (`combo` names the combination). On Linux (X11) and Windows that is every combination with the Super, Win, Meta or Hyper key, Ctrl+Alt with any other key, the switchers (Alt+Tab, Alt+Esc, Ctrl+Esc, Ctrl+Shift+Esc) and, on Linux, Alt+F1 to Alt+F3. On macOS, where Cmd is the ordinary app modifier, it is the system chords: Cmd+Space and Ctrl+Space, Cmd+Tab, Cmd+Option+Esc, Cmd+Shift+3 to 6, Ctrl+Cmd+Q, Cmd+Shift+Q, Cmd+Option+D, Ctrl+arrow keys, Ctrl+F1 to F8, F3, F4, F11 and Cmd+F5. On every desktop it is also Print Screen and the launcher, browser, media and power keys (`XF86*`, `LaunchApp1`, `BrowserHome`, Fn/Globe). The list is `systemShortcut` in `src/shortcuts.ts`. Residual risk: shortcuts that the person binds themselves (a custom window-manager binding, a third-party launcher, a Windows shortcut-key hotkey on Ctrl+Shift) cannot be listed. The meta checks the app in front again before the next action, so such a shortcut reaches at most its own side effect. Closing or hiding the approved app (Alt+F4, Cmd+Q, Cmd+H) is app-local and allowed; the app that comes to the front next is checked like any other. On Windows, a single character that the keyboard layout types with AltGr is sent as Ctrl+Alt plus that key, so a hotkey another program registered on such a chord can still fire; the meta cannot see that from the key name, and the Windows provider's own check is tracked in BOFF-18648. On macOS the `keys` array is one chord (`["cmd", "space"]`), and the meta checks it that way too.
- **Steward in control.** The first accepted action starts a session. Providers that implement `showIndicator` draw it on screen, `vibe desk status` and `GET /api/desk/session` show it, and the server gets a `desk.session` `started` event. Only one Steward is in control at a time. The session ends after 5 minutes without an action, when consent is withdrawn, or when the kill switch is pressed, and the server gets `desk.session` `ended` with the reason. Ending the session also aborts the Steward's actions still running.
- **Kill switch.** `vibe desk kill` (or `POST /api/desk/kill`) aborts every action in flight at once and refuses all new ones. It also withdraws every approval, so after `vibe desk resume` each Steward needs a new approval. The switch takes hold in memory before the consent file is written, so it holds even when the disk is full; the daemon keeps retrying the write. An action that was on its way to the provider when the switch was pressed is stopped too, even if the switch was released again in between. The daemon checks for a kill switch pressed from another process every 100 ms (nominal), and that check never waits for the slower agent config read of the same tick. A provider with its own stop control (the macOS menu bar item and hotkey) presses it through the `desk`/`kill` service, which can press the switch but never release it.
- **Pause on your input** (S-16567). While a session is active and the person's setting for its holder kind is on, the meta listens to the providers' `onUserInput` hook. The person's own mouse or keyboard input (never injected input) then aborts the session's own actions in flight (answered `LEASE_PREEMPTED`; live-view streams and other callers are not touched), raises the fence of every desk the session acted on above its lease token and remembers the lease token (the last 32 per Steward), so that lease is refused `LEASE_PREEMPTED` on any desk, and ends the session with `desk.session` `ended`, reason `preempted`, which BotManor reads as "the person took control" (it pauses the run until the owner hands it back, with a new lease). Consent and the kill switch are not touched. Defaults: on for FluidGrids (workflow) sessions, off for Steward sessions until a Stewards owner agrees to change that (plan gate HG-7b). The setting is changed only on the machine: `vibe desk pause-on-input`, or `POST /api/desk/settings` from a loopback peer without proxy, tunnel or browser headers. The bridge cannot change it; `GET /api/desk/health` and `desk.health` report it read-only. Every change is audited as `desk.settings.changed` (`source` `api`, or `cli` for a change the CLI wrote, noticed within 100 ms). Under a non-default agent profile the plugin's routes run without the server's peer address, so `POST /api/profiles/<profile>/desk/settings` always answers `403`; use the CLI there.

### FluidGrids workflows

A FluidGrids workflow passes the same checks as a Steward (P2-04c, desk contract v3 section 8). The request names a consent subject instead of a Steward:

| Subject                                | What the person approves                                                                                                                                     |
| -------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `workflow:<workflow key>`              | One workflow at one version. A new version, or a changed automation grant, is refused with `CONSENT_REQUIRED` and waits for a new approval                   |
| `fluidgrids_automation:<workspace id>` | FluidGrids automation of that workspace in general, under one automation grant (id and version)                                                              |
| any workflow, on a workspace robot     | Nothing per workflow. The person enrolled the machine with `vibe desk robot on`. A workflow that comes with an automation grant still needs its own approval |

- **Approving.** `vibe desk status` lists waiting requests with a ready command. `--request <digest>` is required, so the approval is for the version that was shown. A request without apps needs `--apps`, or the workflow can act in no desktop app.
- **Only on the machine.** Approving and withdrawing work through the CLI, or through `POST /consent/subject/:kind/:ref/approve` and `/revoke` under the same local-only rule as `POST /settings`. Enrolling a robot works through the CLI only. The bridge can do none of these (threat review DR17).
- **Robot apps.** On a robot enrolled with `--apps`, a workflow may use the apps that are on both lists, compared as written. Enrol with the same names the workflows use (`Microsoft Excel`, not its platform id). Enrolling and leaving are audited as `desk.robot.changed`.
- **Shell and files.** `shell` and `write_file` are refused with `SHELL_NOT_ALLOWED` unless the person said `--allow-shell` (DR5b).
- **In control.** One holder is in control at a time, Steward or FluidGrids. A workflow that finds someone else in control gets `DESK_UNAVAILABLE`. A FluidGrids session gives way to another workflow, or another version, that comes with a newer lease (a higher fencing token) on the same desk; it then ends with reason `superseded`. It never gives way to a Steward, nor a Steward to it. Its session pauses on the person's input by default. The indicator state and `desk.session` events carry `holderKind: "workflow"`, with `stewardId` set to the subject (`workflow:<key>`) and `stewardName` to the whole label (`FluidGrids workflow <name>`). Steward events and state have no new fields.
- **Kill switch.** It withdraws FluidGrids approvals too. A robot enrolment stays: nothing runs until the person releases the switch on the machine, and `vibe desk resume` then says that the machine is still a robot. On a robot, `POST /resume` is refused from anywhere but the machine.

```bash
vibe desk consent approve-subject workflow:<key> --request <digest> [--apps "Excel,SAP"] [--allow-shell]
vibe desk consent revoke-subject workflow:<key>
vibe desk robot on --pool <pool key> --apps "Excel,SAP"   # or --all-apps; add --allow-shell for shell and file writes
vibe desk robot off
```

The approvals, waiting requests and enrolment are kept in the same file, under `subjects`, `pendingSubjects` and `robot`. A file that only Stewards use has none of these keys and keeps its exact form. An older desk plugin ignores them and drops them on its next write, so after a downgrade every workflow must be approved again.

### Commands and storage

The person manages this from the machine:

```bash
vibe desk status                                   # who is in control, kill switch, approvals
vibe desk consent approve <stewardId> --request <digest> [--apps "Safari,Notes"] [--allow-shell]
vibe desk consent revoke <stewardId>
vibe desk kill
vibe desk resume
vibe desk run <script.json> [--input name=value] [--apps "Notepad,notepad.exe"] [--allow-shell] [--provider <name>]
vibe desk pause-on-input                           # show the setting
vibe desk pause-on-input on --for steward          # on or off; --for steward, workflow or all (default all)
```

Decisions, and the pause-on-input choices, are kept in `desk-consent.json` (mode 0600) in the profile data directory. A damaged file reads as "kill switch engaged, nothing approved". The daemon and the CLI serialise their writes with a lock file next to it (`desk-consent.json.lock`), so a request recorded by the daemon never writes over a kill switch or a revoke from the CLI. A lock older than 10 seconds is from a writer that died and is taken over (only one writer breaks it, under a second lock file). The CLI waits up to 2 seconds for the lock; the daemon waits at most 50 ms so its event loop keeps running, and records a waiting request on its next try. A writer that cannot get the lock says so and changes nothing. The lock holds a random token, and a writer that lost it to a takeover neither writes nor releases it. Residual: a writer that stalls for more than 10 seconds between that last check and its rename could still write over a newer decision; writers hold the lock for milliseconds.

`desk.act` payload over the bridge: the `POST /act` body below plus `"steward": { "id", "name", "grantId", "grantVersion", "apps": [...] }`. FluidGrids sends `"deskContractVersion": 3` and `"subject": { "subjectKind", "subjectRef", "subjectVersion"?, "displayName", "grantId"?, "grantVersion"?, "apps": [...] }` instead. A subject of kind `steward` is the same as the `steward` block.

## HTTP API

The agent mounts these routes under `/api/desk`, behind its own authentication:

| Route                                      | Purpose                                                                                                |
| ------------------------------------------ | ------------------------------------------------------------------------------------------------------ |
| `GET /providers`                           | Registered providers, their kind, and the actions each supports                                        |
| `GET /health`                              | Readiness, remote control, kill switch and pause-on-input state                                        |
| `POST /act`                                | Run one action                                                                                         |
| `POST /fence`                              | Raise a desk's fence after a takeover                                                                  |
| `GET /session`                             | The Steward in control, or `null`                                                                      |
| `GET /consent`                             | Approvals, pending requests and kill switch                                                            |
| `POST /consent/:stewardId/approve`         | Approve a pending request (`{ "apps"?: [...] }`)                                                       |
| `POST /consent/:stewardId/revoke`          | Withdraw an approval                                                                                   |
| `POST /consent/subject/:kind/:ref/approve` | Approve a waiting FluidGrids subject, from this machine only (`{ "request", "apps"?, "allowShell"? }`) |
| `POST /consent/subject/:kind/:ref/revoke`  | Withdraw it, from this machine only                                                                    |
| `POST /kill` / `POST /resume`              | Press or release the kill switch (release: from this machine only on a workspace robot)                |
| `GET /settings`                            | The person's local settings (`pauseOnInput`)                                                           |
| `POST /settings`                           | Change them, from this machine only (below)                                                            |
| `GET /capabilities`, `GET /sessions`       | What a script can use on this desk; the machine's sessions and who is busy on them                     |
| `POST /run`, `GET /run/:jobId`             | Run a script and read its events, from this machine only                                               |
| `POST /run/:jobId/cancel`                  | Stop it                                                                                                |
| `GET /stream` (WebSocket)                  | Live view and takeover of a desk, served by the agent (below)                                          |

`POST /act` body:

```json
{
  "provider": "desk-browser",
  "deskId": "desk-1",
  "fencingToken": "42",
  "idempotencyKey": "step-17",
  "timeoutMs": 10000,
  "action": { "type": "click", "target": { "by": "ref", "ref": "e12" } }
}
```

`POST /settings` takes `{ "pauseOnInput": { "steward"?: boolean, "workflow"?: boolean } }`. It answers `403` unless the request comes from a loopback peer and carries none of `cf-connecting-ip`, `cf-ray`, `cf-ipcountry`, `cdn-loop`, `x-forwarded-for`, `x-forwarded-host`, `x-forwarded-proto`, `x-real-ip`, `forwarded`, `true-client-ip`, `origin` or `sec-fetch-site`. The agent's quick tunnel reaches the agent from loopback, but with Cloudflare's headers, so a request through the tunnel is refused even with the agent's key (threat review DR17).

`fencingToken` is a decimal string, because JSON has no big integers. A screenshot comes back as `screenshotPngBase64`. A request that is not valid gets `400`. A desk-level refusal (stale token, kill switch, outside the folder) gets `200` with `ok: false` and an `error.code`.

Other plugins reach the same manager in process as the `desk` / `manager` service, and the agent reaches the live view stream as the `desk` / `stream` service.

## Live view and takeover stream

`GET /api/desk/stream` is a WebSocket for BotManor's live view and takeover (BOFF-16552). The agent owns the socket, because the plugin router behind the agent's `/api/*` catch-all cannot upgrade a connection, and it hands each accepted socket to this plugin's `desk` / `stream` service. The socket needs `@vibecontrols/agent` with the desk stream socket (BOFF-16552). The agent authenticates the upgrade like any other request and requires the `mutate` scope (or the administrator key) for it, because a control stream clicks and types. On a cloud desk only wspace-sandbox-svc can reach it, after wspace-botmanor-svc has checked the desk lease.

The upgrade request names the stream in headers:

| Header                 | Value                                      |
| ---------------------- | ------------------------------------------ |
| `x-desk-id`            | The desk                                   |
| `x-desk-fencing-token` | The lease's fencing token (decimal)        |
| `x-desk-stream-mode`   | `view` or `control`                        |
| `x-desk-lease-holder`  | `RUN` (a Steward) or `PERSON` (a takeover) |
| `x-desk-provider`      | Optional: the desk provider plugin to use  |

- **Frames.** The stream sends one binary message per screen image, two per second by default. The providers capture PNG, and the stream re-encodes each frame as JPEG at quality 65 (`frameFormat` and `jpegQuality` stream options) with the runtime's `Bun.Image`, which is several times smaller for a desktop. When the runtime cannot encode, the stream sends the PNG instead. Pointer positions are always scaled to the captured screen size. The stream skips a frame rather than queue it when the viewer falls behind. A frame is not an action: it does not move the fence, does not use an idempotency slot and is not audited one by one.
- **Input.** Only a `control` stream on a `PERSON` lease takes input. The viewer sends small JSON messages (`pointer`, `wheel`, `key`, with positions as fractions of the screen), and the stream turns them into `click`, `scroll`, `type` and `key` actions under the stream's fencing token. A takeover therefore fences the Steward out exactly as its own actions would. Input is not audited one key at a time and takes no idempotency slot, so the Steward's own idempotency entries are kept. A `view` stream closes on any input.
- **Ending.** The stream closes with `4410` as soon as the desk's fence passes its token (the lease moved on), and with `4503` when the kill switch is pressed, remote control is off or the desk cannot take screenshots. `4400` is a bad request, `4403` input or control that is not allowed, `4429` too much input.
- **Privacy.** What a person types during a takeover goes to the provider and nowhere else. It is never logged or audited, and no event is recorded per key, so the audit holds neither the length nor the timing of what was typed. When the stream closes it audits `desk.stream` with the desk, mode, holder, counts and close code only.

## Live view over the bridge

An own machine has no port the platform can reach, only the agent's outbound bridge to wspace-vibecontrols-svc. Its live view and takeover therefore run over the bridge (desk contract v3 section 10, S-16552a). The agent passes three bridge commands to the `desk` / `remote` service:

| Command             | Payload                                                                                                | Answer                                                              |
| ------------------- | ------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------- |
| `desk.stream.start` | `{ streamId, sessionKey, viewer: { holderKind, holderRef }, maxFps?, maxWidth?, quality?, provider? }` | `{ ok, streamId, maxFps, maxWidth, quality }` (the values in force) |
| `desk.stream.stop`  | `{ streamId }`                                                                                         | `{ ok, streamId, stopped }`; idempotent                             |
| `desk.input`        | `{ streamId, sessionKey, fencingToken, events }`                                                       | `{ ok, applied }`                                                   |

- **Frames.** JPEG from the desk's provider, at most 5 a second, at most 1,280 px wide (and 4,096 px high), quality at most 60 and at most 256 KiB; the quality is lowered for a busy screen, and a screen that still does not fit is skipped. An unchanged screen is not sent again, except as a keyframe every 5 seconds for a viewer that joins a running stream. Frames of all streams go to the agent one at a time, at least 205 ms apart (the agent and the server allow 5 a second per agent), through the agent's `agent` / `bridge` service (`publishFrame`), which sends each as a binary `desk.stream.frame` message and drops it while the bridge is backed up. On a desktop desk whose session has an app allow list, frames show only the approved apps: the provider blacks out the others, as it does for the session's own screenshots, and a provider that cannot do that does not stream (`UNSUPPORTED_ON_DESK`).
- **When it streams.** Only between `desk.stream.start` and `desk.stream.stop`. A stream also ends when the bridge closes or reconnects (`connectionEpoch` changes), when another session takes control, on the kill switch, when remote control is turned off, after 5 capture failures in a row and after 4 hours. At most 2 streams run at once. To start one, remote control must be on, the kill switch off, and a Steward or FluidGrids subject the person approved must be in control of the machine (a session is active): the bridge never shows a screen that no approved session is working on. Every stream ends when that session ends because of the kill switch, a withdrawn approval, the person taking the machine back or another subject taking over. Each frame checks again that a session is in control; when none is (the session went idle), the stream lives on only while takeover input keeps reaching the desk, at most 5 minutes after the last input, so a takeover can outlast the session's idle window and a view alone cannot. A takeover without a session still answers to the person at the machine: every frame and every input event checks that the approval the stream was opened under still holds, so a revocation ends it (`LOCAL_CONSENT_OFF`, audit reason `consent_revoked`), and with pause on input on for that session's holder kind, the person's own input ends it (audit reason `preempted`).
- **Input.** Accepted only on a running stream of the same session, and only when `fencingToken` equals the desk's current (highest) fence. A takeover raises the fence first (`desk.fence` from the lease authority), so any other token, the robot's or the Steward's included, is refused `STALE_FENCING_TOKEN`. Events (at most 100 a message: `pointer_move`, `pointer_down`, `pointer_up`, `wheel`, `key_down`, `key_up`, `text` of at most 1,000 characters) are in frame pixels and become `click`, `scroll`, `type` and `key` actions in screen pixels. System shortcuts stay refused on an own machine (`LOCAL_CONSENT_OFF`). The whole message is refused before anything runs when the stream, the session, the token or a shortcut does not match.
- **Errors.** `BAD_REQUEST`, `DESK_OFFLINE`, `UNSUPPORTED_ON_DESK` (no screenshot provider, a runtime without a JPEG encoder or an agent without `publishFrame`), `KILL_SWITCH`, `LOCAL_CONSENT_OFF`, `STALE_FENCING_TOKEN`, `TOO_MANY_REQUESTS`, `STREAM_CLOSED`, `DESK_UNAVAILABLE` (no frame sent yet, or the provider did not take the input).
- **Who knows.** Each start is audited as `desk.stream.started` with the stream and session ids, the provider and the viewer's holder kind and reference; each end as `desk.stream` with counts and the reason. Neither holds a frame or anything typed. While a stream runs, providers that implement `showViewing` show that the screen is being viewed, and `desk.health` reports `viewing` (the number of streams).

## Running a whole script

A FluidGrids desktop script (`@burdenoff/ui-engine`, desktop schema) can run on the machine as one job (desk contract v3 section 7, P2-04a). The agent passes these bridge commands to the `desk` / `remote` service:

| Command         | Service method        | Answer                                                                                            |
| --------------- | --------------------- | ------------------------------------------------------------------------------------------------- |
| `desk.run`      | `run(payload)`        | `{ jobId, accepted, replay?, error? }`; the script then runs on its own                           |
| `desk.cancel`   | `cancel(payload)`     | `{ ok, jobId, cancelled }`; `cancelled` is false when no such job runs                            |
| `desk.resume`   | `resume(payload)`     | `{ ok, jobId, error? }`                                                                           |
| `desk.sessions` | `sessions()`          | `{ ok, sessions }`; empty while remote control is off                                             |
| `desk.health`   | `health({ payload })` | As before; with `deskContractVersion: 3` in the payload it also has `capabilities` and `sessions` |

- **Same rules as one action.** Every step passes the kill switch, the approval, the app allow list, the system shortcut rule, the fence and the guard. A window list shows only approved apps.
- **Starting.** The checks run in this order: kill switch, remote control, fence, approval, one script at a time and session usable, schema and capabilities, shell. A refused request has no effect. A repeated `idempotencyKey` gets the first answer, and the end of a finished job is sent again.
- **Shell.** Commands, file writes, opening an app with arguments and opening a terminal need `allowShell` in the request and the person's `--allow-shell`. `desk.allow-shell=off` refuses them all.
- **Cancel.** The script stops between actions and runs its clean-up steps. An action still running after 3 seconds is aborted, and the job ends within 10 seconds. The kill switch stops it at once, without clean-up.
- **Pause.** A takeover (a raised fence) or the person's own input stops the action in flight, and then the desk sends `paused`. Live-view input is refused until then. A hand back with a newer token runs the interrupted step again. A job that is still paused at its deadline fails with `LEASE_PREEMPTED`.
- **Losing the server.** No new action starts once the last answered bridge message is 30 seconds old. At 60 seconds the script ends with `DESK_UNAVAILABLE` (`bridge_lost`), without clean-up.
- **Events** go up as `{ jobId, seq, event }` through the agent's `agent` / `bridge` service, which needs `publishJobEvent`, `connectionEpoch` and `contactAgeMs` (P2-06); with an older agent `desk.run` is refused (`agent_outdated`). At most 4 are sent a second, and at most 2 MiB and 5 minutes wait; the last checkpoint and the end are always kept.
- **Checkpoints** hold the index of the last finished top-level step (`stepIndex`, from 0) and the script's variables. `startAtStep: stepIndex + 1` with the `checkpoint` resumes there.
- **Screenshots** are sent only from a desk that masks secret fields itself and did so: the X11 desk today. On other desks the job logs that none are sent (threat review DR10, BOFF-18783).
- **Secrets.** A script cannot type a secret yet, so `secret_fill` is not among the capabilities (P2-17c).
- **Session recordings** (P5-13c). A request with `recording: { mode: "always" | "keepOnFailure" }` records the run for playback in the run view. The desk takes at most 2 frames a second, only from a desk that masks secret fields itself (X11 and Windows today), only under the person's app scope (windows of other apps are blacked out by the provider), never during or right after a secret step, and never while a person has the desk. Frames are JPEG, at most 1,280 pixels wide, in batches of 20: a gzip of newline-delimited JSON `{ seq, ts, w, h, jpeg }`. Uploads go through the agent's bridge request `desk.recording` (needs an agent with `recordingRequest`; an older agent runs the script without a recording and logs why): `upload_request` gets one signed PUT URL per batch (at most 5 minutes, bound to the run, task and lease), the desk PUTs the batch with exactly the headers it was given (HTTPS only, no credentials, 60-second limit), and `batch` registers it. At the end the timeline (step ids, paths, kinds and error codes; never values) is uploaded the same way and `finished` reports the number of batches produced. Under `keepOnFailure` a run that succeeded sends `finished` with `discard: true`. A quota refusal (`QUOTA_EXHAUSTED`, `QUOTA_NOT_PROVISIONED`), a size, duration or batch limit, or the recording kill switch (`RPA_DISABLED`) stops the recording, which then ends PARTIAL with that reason; the script itself is never failed or delayed by its recording.

`vibe desk run script.json` runs a script for the person at the machine. It asks for consent as `workflow:local.<file name>`, with the script's hash as its version: the first run is refused, `vibe desk status` shows the approve command, and a changed script needs a new approval. Subject names that start with `local.` are kept for these scripts: the desk refuses a server request that names one, so approving a local script never lets the server run it. Press Ctrl+C to cancel it. Your own mouse or keyboard input ends it while pause on input is on for FluidGrids, because no server can hand it back.

## Actions

The vocabulary is the one in `@vibecontrols/plugin-sdk/desk`, shared with the BotManor server: `screenshot`, `snapshot`, `click`, `type`, `secret_fill`, `key`, `scroll`, `navigate`, `focus_window`, `shell`, `read_file` and `write_file`. Every action is validated field by field before a provider sees it. The version 3 actions (`find`, `invoke`, `open_app` and others) reach a provider only from a script that runs on the machine.

## Writing a provider

A provider implements `DeskBackend` and registers it from `onServerStart`:

```ts
import type { DeskBackend } from "@vibecontrols/plugin-sdk/desk";

const backend: DeskBackend = {
  kind: "x11",
  actions: ["screenshot", "click", "type", "key"],
  async act(action, { signal, paths }) {
    // Use `paths.path` / `paths.cwd` for file and shell actions, never the raw action fields.
    return { ok: true };
  },
};

export function createPlugin() {
  return {
    name: "desk-x11",
    version: "1.0.0",
    onServerStart(_app, host) {
      host.serviceRegistry?.registerProvider?.("desk", backend, "desk-x11");
    },
  };
}
```

A desktop provider should also implement the optional `DeskSafetyHooks`: `activeApp(signal)` returns the app in front (`{ name, bundleId? }`), so the app allow list can be enforced, and `showIndicator(state)` shows or hides the on-screen "in control" indicator: "Steward <stewardName> is in control", or "<stewardName> is in control" when `state.holderKind` is `"workflow"`. `onUserInput(listener)` returns an unsubscribe function and calls the listener with `{ kind: "pointer" | "keyboard" }` for the person's own input only: never for injected input (its own actions, the live-view takeover, any other program's synthetic input). It may coalesce bursts, starts watching on the first subscription and stops after the last unsubscribe. `showViewing(state)` shows or hides that the screen is being viewed over the bridge stream: `state` is `{ since, viewers }` with the viewers' holder kinds (`workflow`, `steward`, `person`), or null when nobody watches. It is separate from `showIndicator`, so a provider without it keeps exactly today's indicator.

It should also set `enforcesAppScope: true` and honour `context.appScope` (`DeskAppScope`, `{ apps }`: the approved names, trimmed and lower-cased) in `act`. An app is in scope when its name or platform id, trimmed and lower-cased, is in `apps`. With a scope, the provider:

- refuses a point, ref or window target whose window belongs to an app outside the scope, judged by the window that receives the input there (the top window at that point), not by the app in front;
- checks the app in front after it clicked or focused a target and before every keystroke of `type` and `key`, and stops if that app is outside the scope or changed;
- refuses an untargeted `scroll` when the window under the pointer belongs to an app outside the scope;
- leaves out of a `snapshot` every element and window whose app is outside the scope, or whose spot on screen another app's window covers;
- blacks out of a `screenshot` every pixel drawn by an app outside the scope, and the desktop behind all windows.

Every such refusal uses `LOCAL_CONSENT_OFF` and the message `app '<name>' is not on the allow list` (`notOnAllowList`, with `none` when no app's window is at the target), so the meta can audit the app. A provider without the flag gets only `focus_window`, `key` and untargeted `type` on a person's own machine (BOFF-18156). Such a provider should still check the app in front again right before it injects input, because focus can change between the meta's check and the action.

## Development

```bash
bun install
bun run sanity   # format, lint, type check, build, tests
```

## License

MIT
