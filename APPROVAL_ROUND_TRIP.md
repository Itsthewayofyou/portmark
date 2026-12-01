# Approval round trip — design

**Status: ACCEPTED (2026-11-30) with the three recommended owner decisions below. PR-A built; PR-B and
PR-C not started.**

## Problem

A tool call that needs approval pauses the task (`awaiting_input`). Today nobody outside a Python test
can finish that approval. A probe on main `fd9ce93` (an A2A client that uses only the A2A answer and
its own envelope) found five gaps:

| # | Gap | Evidence |
|---|---|---|
| G1 | The resume must carry the stored checkpoint generation, in the envelope state and in the token. The A2A answer does not include it. A wrong value is refused: HTTP 400, "stale checkpoint generation". | Probe: generation 0 and 1 refused, 2 ran the payment |
| G2 | The approver cannot see what they approve. The waiting task gives `arguments_hash`, not the arguments, and the host stores the arguments nowhere durable. | `host.py` `_approval_gate`: `state.result` has the hash only; `provider.proposed` audit has kind and tool only |
| G3 | On resume the host asks the provider AGAIN and checks the token against the new proposal. A real model can propose different arguments (an amount in other words, a reordered field), and then the approval is refused. The design only works with a deterministic provider. | `verify_approval(token, …, decision.arguments, …)`; test provider `_PayOnce` "so a resumed run re-proposes it" |
| G4 | No command signs an approval token. Tests build them by hand. | `tests/authority_fixtures.py` `ApprovalAuthority.issue` |
| G5 | A waiting task maps to A2A state `working`. A2A has `input-required` for this. | `a2a_types._task_state` |

Not a gap: `portmark keygen` already makes an Ed25519 key that `approval_authorities` accepts.

## Goals

1. An A2A client can complete an approval with no knowledge of host internals.
2. The approver sees the exact call (tool and arguments) and signs only that call.
3. What runs after approval is exactly what was approved: not a new proposal.
4. Nothing becomes weaker. Every check that runs today still runs at launch.

Not goals (later): an approval web UI, a "deny" token, multi-approver quorum, key custody in a
KMS or HSM (planned), approval over MCP.

## Design

### D1. The host records the paused call in its own checkpoint

When the gate pauses a call, the host writes a **pending call** into the state it persists for the
paused checkpoint, under `state.memory["pending_approval"]`:

| Field | Value |
|---|---|
| `request_id` | random 128-bit hex |
| `checkpoint_generation` | the generation of the paused checkpoint (the value the token must carry) |
| `tool`, `arguments` | the canonical arguments the gate checked (the detached copy) |
| `arguments_hash`, `policy_hash`, `reason` (`impact` / `amount`) | as today |

Why the checkpoint and not a new table: it is the same write as the pause, so it is atomic with no
extra transaction; it needs no schema change (SQLite stays at v17, PostgreSQL at v15); and checkpoint
encryption (EV-006) covers it.

**The trust rule:** the host reads the pending call ONLY from its own stored checkpoint
(`store.load_checkpoint`) at resume admission, before the first persist. A `pending_approval` key in
the client's resume envelope is ignored and dropped. The client never receives the arguments: the
A2A answer carries ids and hashes only (same minimisation as finding #4).

A new table (`approval_requests`, schema bump to SQLite v18 / PostgreSQL v16) stays the fallback if a
later need (listing all open requests across tasks, an approval UI) outgrows a per-task field.

### D2. The A2A answer says what the client needs (closes G1, G5)

For a paused task the answer becomes:

- `status.state` = `input-required`.
- The artifact adds `checkpoint_generation` beside `result` (PR-A, built). It belongs to the task, not
  to the approval: an agent that asks for input needs it to resume too.
- `result` adds `approval_request_id` (PR-B). It keeps today's fields.
- Still no arguments.

### D3. Resume replays the recorded call, not a new proposal (closes G3)

On a resume, the host reads the pending call from its stored checkpoint (D1). Three cases:

- **A token for that `tool` in `state.memory.approvals`:** the host takes the recorded `tool` and
  `arguments` as the step's decision and skips `provider.decide`. Everything after that is today's
  path, unchanged: grant and constraint check, spend reservation, `verify_approval` (now against the
  recorded arguments), durable one-time consume, cancel check, launch. The pending call is cleared in
  the same persist.
- **No token:** the pending call is cleared (**superseded**) and the model is asked again, as today. The
  model may then propose something else (for example a cheaper item under the threshold), which takes
  the normal path. This keeps "don't buy that, try something else" possible.
- **No pending call stored** (a task paused before this change): today's path, unchanged: ask the
  model and require the token's hash to match its proposal.

In every case, a policy reload or a narrower resume permit that no longer allows the call is refused
as today. Replay never skips a check; it only skips asking the model.

Audit: a new `approval.replayed` event (request id and tool, no arguments) before `approval.granted`.

### D4. Approver commands (closes G2, G4)

Two operator commands. The approver's private key never goes on the host.

1. `portmark approval show <task_id> [--out request.json]` (on the host, reads the stored checkpoint).
   Prints the pending call: tool, arguments, amount, reason, generation, request id. `--out` writes it,
   with the permit's subject, audience and nonce, as a file to carry to the approver's machine.
2. `portmark approval sign --request request.json --key-file approver.key --key-id … --approver …
   [--ttl 300] --confirm` (on the approver's machine):
   - Recomputes `arguments_hash` from the arguments in the file and **refuses** if it differs from the
     file's `arguments_hash`. What the approver sees is what they sign.
   - Prints the call and needs `--confirm`.
   - Refuses a key file readable by group or others (same rule as the SQLite store, `0600`).
   - Writes the signed token JSON. The TTL caps the token, default 300 s, max 3600 s.

A swapped or edited request file fails closed: the host checks the token's hash against the
recorded call (D3), so a token for other arguments is refused.

### D5. The client resumes

The client puts the token in `state.memory.approvals[tool]`, sets `state.checkpoint_generation` from
the A2A answer, re-seals with its own key and sends it again. `portmark envelope` gets
`--resume-from answer.json --approval token.json` so no Python is needed.

## Threats (adds to `THREAT_MODEL.md` TM-008)

| Threat | Control |
|---|---|
| Approver signs something other than what runs | D3 replays the recorded call; the token hash is checked against it |
| Edited request file shown to the approver | `approval sign` recomputes the hash; the host re-checks against the store |
| Model changes the call after approval | D3: the model is not asked; the recorded call runs |
| Token replay / reuse on a later step | unchanged: generation binding + durable one-time consume |
| Approver key stolen | key custody (KMS/HSM) is planned, not here; the key is never on the host; a short TTL limits a stolen token |
| Arguments leak through A2A | arguments stay in the host's checkpoint; A2A carries ids and hashes only |
| Client forges a pending call in its resume envelope | ignored: the host reads the pending call only from its stored checkpoint (D1 trust rule) |
| Store insider edits the stored pending call | same class as TM-005: the audit chain records `approval.requested` with the hash, and the token hash must still match |

## Plan (three PRs, each small enough to review alone)

1. **PR-A: A2A visibility (D2).** `input-required` + `checkpoint_generation` in the answer. Turns the
   probe into a passing ASGI round-trip test. Small; no schema change.
2. **PR-B: pending call + replay (D1, D3).** No schema change. Tests for: replay runs the recorded
   call; a provider that would propose other arguments is never asked; a forged `pending_approval` in
   the envelope is ignored; no token supersedes and asks the model; a task with no pending call keeps
   today's path; a reload narrows; mutation calibration of the replay switch.
3. **PR-C: approver commands (D4, D5)** + `POLICY.md` setup section (keygen → `approval_authorities` →
   `policy check` with 0 warnings). Example policies keep 0 trusted approvers (fail closed); the docs
   show how to add one.

## Owner decisions

1. **Replay the recorded call (D3), or keep asking the model and require the same arguments?**
   Recommended: replay. Asking again works only with a deterministic model.
2. **Approver sees the arguments from the host store (D4), or add them to the A2A answer?**
   Recommended: host store. The A2A client may not be the approver, and the answer is minimised today.
3. **A resume with no token: supersede and ask the model again (D3), or keep the task paused?**
   Recommended: supersede. It keeps today's behavior and lets a user say "try something else".
