# Changelog

## Unreleased

- **Changed:** `hermes lumoauth setup` says that approvals through LumoAuth also go to the Slack and Discord
  approval channels of your organization when those are set up. The channels are part of every LumoAuth plan.
  The README and the release notes say the same. The Guard checks tool calls exactly as before.

## 1.0.0 — 2026-12-26

- **Security:** protected files are recognised in more forms of a path. The Guard now checks each path in every
  form in which Hermes or a program can open it. This covers links, `file:` addresses, `~name`, the links in
  `/proc`, wildcards, Windows paths and the folder in which the session's shell is. It also covers a search of
  several folders and every form of a patch header that Hermes reads. Update the plugin to get these rules.
- **Security:** the video address of `video_analyze` and the output file of `text_to_speech` are now checked as
  paths, because Hermes opens local files there.
- **Security:** a call with more arguments or a longer command than the Guard can read now asks a person. Before,
  the Guard did not check the rest.
- **Security:** after an approval through LumoAuth, the Guard checks the call once more before it runs. A lock, a
  suspended agent or a rule that applies only now stops the call, and the approval is not used.
- **Changed:** a search, copy, move or deletion of a folder that holds a credential store asks first. Examples are
  your home directory and `/`. Searches inside a project do not ask.
- **Changed:** writing to files from which a coding agent, an editor or Git runs code later asks first. Examples
  are `.claude/settings.json`, `.mcp.json`, `.vscode/tasks.json` and `.git/hooks`. A shell command that names one
  of them asks too.
- **Changed:** reading the environment or the open files of a process in `/proc` asks first, with file tools too.
- **Changed:** an approval request says how many arguments it does not show, and shows first who gets something,
  how much and where. It never hides a value that a shell would run. `author`, `keywords` and an argument named
  `key` are no longer hidden. Of a long `key` value the first 16 characters are shown.
- **Fixed:** hiding secret values in a very long argument no longer takes a long time.
- **Changed:** LumoAuth approvals now work on every LumoAuth plan, and the agent needs no switch for them. The
  approval request no longer names a user (`on_behalf_of`), so LumoAuth asks the agent's own owner. Before, the
  Guard used a LumoAuth approval only when the agent had the **Can act on behalf of users** switch. With
  `approvals: lumoauth` the Guard now always asks through LumoAuth. With `approvals: auto` it asks through
  LumoAuth first.
- **Changed:** where an approval request goes. Every request is in the owner's approvals inbox in LumoAuth.
  LumoAuth also sends it to the owner's LumoAuth app when they have it, and to your Slack and Discord approval
  channels. The channels are part of every LumoAuth plan. Messages, `hermes lumoauth status` and
  `/lumoauth` name the inbox, and status and the log show the address of the page where the owner answers.
- **Changed:** with `approvals: auto`, the call does not stay on hold for a request that reached only the
  inbox. LumoAuth sends no notification for such a request, so the Guard asks in Hermes's own prompt for that
  call. For the next hour the Guard asks in Hermes, without a new request to LumoAuth. After that hour it sends
  a request to LumoAuth again. The request that reached only the inbox runs nothing, also when the owner answers
  it later. With `approvals: lumoauth`, the call stays on hold until the owner answers in the inbox. So an
  install with `auto` and no LumoAuth app keeps Hermes's prompt, as before.
- **Changed:** with `approvals: auto`, an owner who has the LumoAuth app or an approval channel is now asked
  there, also when the agent's switch is off. The call then stays on hold until the owner answers, so Hermes
  must wait longer than its default of 30 seconds for the plugin. `hermes lumoauth doctor` shows a warning for
  a short `plugins.hook_callback_timeout`, and `hermes config set plugins.hook_callback_timeout 180` sets it.
  Set `approvals` to `host` to keep only Hermes's own prompt.
- **Changed:** with `approvals: auto`, the Guard now sends an approval request to LumoAuth also for an agent
  without the switch. Before, such an install sent none. The request carries the tool, the reason, the
  capability, the risk and up to five argument lines, with secret values hidden. `approvalDetails: none` leaves
  the argument lines out, and `approvals: host` sends no approval request.
- **Changed:** on a plan with a monthly number of approval requests, each request counts from the moment the
  Guard creates it. When the number is used, LumoAuth takes no further request in that month, and approvals in
  Hermes still work. A paid plan has no monthly limit.
- **Changed:** when LumoAuth does not take an approval request, the message, the log, `hermes lumoauth status`,
  `/lumoauth` and `hermes lumoauth doctor` now say what to do. There are five cases. The agent has no owner in
  LumoAuth. The owner's account cannot answer. Your organization used this month's approval requests. Too many
  requests of the agent are still open. A limit rule of your organization does not allow the action. With
  `approvals: lumoauth` the call is blocked, and with `approvals: auto` the Guard asks in Hermes's own prompt.
- **Changed:** `hermes lumoauth setup` no longer asks for the right to act on behalf of users. The approval
  page of a new agent therefore shows no such request. An agent that is already set up keeps its switch as it is.
- **Changed:** `hermes lumoauth doctor`, `hermes lumoauth status` and setup no longer say that LumoAuth
  approvals need delegation. Doctor now says where approvals go: the owner's approvals inbox, the LumoAuth app
  when it is installed, and Slack or Discord when an approval channel is set up.
- **Security:** a LumoAuth approval now holds for one exact call. The approval request carries a SHA-256 digest
  of the tool's name and its arguments (`authorization_details.call_sha256`). After the owner approves, the
  Guard uses the approval in LumoAuth for that digest, once, and the call runs only after LumoAuth confirms this
  use. Before, the call ran as soon as the request had the status `approved`. An approval is never kept for a
  later call: the same call asks again.
- **Security:** the Guard takes a private copy of the arguments before anybody is asked. The decision, the
  approval text and the digest come from this copy. A call whose arguments changed after the owner was asked
  does not run. The message says "The call is not the call that was approved".
- **Changed:** what you see when LumoAuth does not confirm the use of an approval. The call does not run. The
  message to the agent and the log name LumoAuth's reason, for example `grant_used` (the approval was used
  before), `call_mismatch` (the approval is for another call) or `grant_not_active` (the approval was not used
  within 600 seconds). A failed connection during this step stops the call too. No setting turns this step off.
- **Changed:** what you see when your LumoAuth cannot bind an approval to one call. The Guard then blocks the
  call that the owner approved. It says "This LumoAuth deployment cannot bind an approval to one call" once in
  its log, and in `hermes lumoauth status`, `/lumoauth` and `hermes lumoauth doctor`. With `approvals: lumoauth`,
  further calls that need approval are blocked, and nobody is asked. With `approvals: auto`, the Guard asks in
  Hermes's own prompt. Hermes's own prompt always works with `approvals: host`. Five minutes later, at the
  next call that needs approval, the Guard checks LumoAuth again. That check uses no approval and asks no person.
- **Changed:** a call that a LumoAuth approval cannot name is blocked, and nobody is asked. This applies to
  arguments that are not plain JSON values, such as a number that is not finite or a key that is not a string.
  It also applies to a capability with more than 128 characters before or after its last colon. Hermes's own
  prompt still asks for such calls, as before.
- **Changed:** when LumoAuth does not take an approval request, the message now names LumoAuth's reason, for
  example `too_many_pending_approvals`. The call is refused or goes to Hermes's own prompt, as before.
- **Changed:** the copy of the LumoAuth Guard contract in the package is the current one. It adds the six risk
  tiers and their meanings as one list (SPEC §4.2) and the rules for agents built on a framework (SPEC §11,
  `catalog/sdk.json`). The plugin's own decisions do not change.
- **Fixed:** setup's question about receipts said "The arguments stay on this machine." That is true for
  receipts. An approval request through LumoAuth carries the argument lines unless `approvalDetails` is `none`,
  and the question now says so.

## 0.1.4 — 2026-12-17

- **Security:** approval text hides more secrets: members named like passwords, tokens, keys or cookies inside
  nested values, and secrets inside a value, such as a `Bearer` token, a password in a URL, `curl -u`,
  `--password …`, `API_KEY=…`, private keys and well-known token formats. This text also goes to LumoAuth
  when an approval is asked there.
- **Added:** `approvalDetails` (`arguments` or `none`, default `arguments`). With `none`, approval requests
  through LumoAuth (app, Slack, Discord) carry no argument values, only the tool, reason, capability and risk.
  Approvals on this machine still show the arguments.
- **Fixed:** the README said that argument values never leave the machine. That is true for receipts, which
  hold only a digest, but not for approval requests through LumoAuth. The README now says what each one sends.
- **Security:** after untrusted input, `web_extract` now asks for approval when the session has also read private
  data: files, memory, sessions, MCP tool results, or any other tool whose result is not public. A web address
  can carry that data out. Browsing alone (search and fetch) still never asks. To ask after every untrusted
  input instead, add `egress` to `taint.escalate`.
- **Security:** after the agent read untrusted content, an earlier "Allow always" for a capability that is not
  granted no longer lets a call through without asking. Taint now applies to capabilities that are not granted
  too, so such a call asks every time, with the reason "After the agent read untrusted content". This follows
  the LumoAuth Guard contract: taint approvals are never remembered.
- **Fixed:** the first tool call after setup could be blocked with "LumoAuth cannot confirm this agent's
  permissions", because the Guard was still fetching them. The call now waits for that answer, at most 5
  seconds. When the answer does not come or is an error, the call is blocked, as before.

## 0.1.3 — 2026-11-24

Changes asked for in the second review for the Hermes plugin catalog.

- Reporting is opt-in. `receipts` and `reportUsage` default to `false`, and `hermes lumoauth setup` asks about
  each one. The default answer is no. In a script, `--receipts` and `--report-usage` say yes, and `--yes` alone
  says no. Approval requests still send the call's title and argument lines, because the person needs them to
  decide.
- Setup's self-test sends its test receipt only when receipts are on.
- `status` shows whether receipts and token counts are on. The README lists what the Guard sends to LumoAuth.
- After an upgrade, an existing setup keeps `"receipts": true`, which setup wrote into `config.json`. Token
  counts stop, because setup never wrote `reportUsage`. To keep sending them, set `"reportUsage": true`.
- Contract: SPEC §3.1 lists `receipts` and `reportUsage`, both `false` by default, and setup asks about them
  (§8.1).

## 0.1.2 — 2026-11-23

Changes asked for in the review for the Hermes plugin catalog.

- `doctor` no longer reads Hermes's `.env` file or looks for secret values in `config.yaml`, which Hermes
  forbids plugins to do. The gateway checks read the environment, which the `hermes` command loads from `.env`
  when it starts. `secrets.plaintext` now reports only who may read `.env`. Run outside Hermes,
  `lumoauth-hermes doctor` says that it cannot see the gateway settings in `.env`.
- To learn whether Hermes would approve a call without asking, the Guard first reads `HERMES_YOLO_MODE` and
  `approvals.mode` from Hermes's config, then Hermes's public `is_approval_bypass_active()`. Hermes's private
  approval helpers come last, for `hermes -z` and unattended contexts. They can only add a reason to block, and
  when they change, the Guard does without them. `approval_context._get_approval_mode` is no longer used.
- Contract: the `secrets.plaintext` row of SPEC §9 says what the check covers on Hermes.

## 0.1.1 — 2026-11-20

- `plugin.yaml` declares `requires_hermes: ">=0.21.6"`, the oldest Hermes Agent release that the plugin is tested with. Hermes skips the plugin on an older release instead of loading it.
- CI runs the tests inside a real Hermes Agent every week, on `main` and on 0.21.6, and runs `hermes plugins validate`.
- The README documents the `reportUsage` setting.

## 0.1.0 — 2026-11-20

First release of LumoAuth Guard for Hermes Agent (`lumoauth-hermes`, plugin `lumoauth`).

- Checks every tool call in Hermes's `pre_tool_call` hook: allows it, asks a person, or blocks it.
- Classification, hard rules, decision order, taint and approval text from the LumoAuth Guard contract v1.
- Approvals in Hermes's own prompt (terminal panel or chat buttons) or in the LumoAuth app.
- Blocks instead of approving when Hermes would approve without asking (`approvals.mode: off`, `--yolo`,
  unattended `approve` modes).
- Agent identity with `private_key_jwt` and DPoP; the private key stays in `~/.lumoauth/guard/hermes/`.
- Audit entries for every decision, with a SHA-256 digest of the arguments; model token usage reports.
- Commands: `hermes lumoauth setup | status | doctor | lock | unlock | reset`, `/lumoauth`, and the
  standalone `lumoauth-hermes`.
- The `lumoauth-guard` skill.
- Contract v1 as of 2026-11-19: `hostSkills` path class, home-relative roots in the shell scan, path checks
  for MCP and plugin tool arguments, snapshot check before every approval, "session"/"always" answers only
  for capabilities that are not granted, disguising characters shown as U+FFFD in approval text.
- LumoAuth approvals reach the owner's app and the organization's Slack and Discord approval channels: the
  request carries `expires_in` and a structured `meta`, and `status` shows where it waits.
- §4.1a dispatcher tools (catalog `dispatcher` field) with single-use 60 s pre-decisions.
