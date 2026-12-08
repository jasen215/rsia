---
title: Sessions and turns
description: How rsia stores a conversation as an append-only event log, projects it for the model, and runs one turn from prompt to reply.
---

# Sessions and turns

A session is the durable unit of work in rsia. A turn is one request inside it: the
prompt you send, the model calls, the tool calls, and the final reply. This page explains
how the two fit together and why a session survives everything the client does.

## Sessions are the durable unit

A session binds an agent, a workspace, and a preset at creation time. Those bindings do not
change for the life of the session. Switching role or workspace means starting a new session,
which keeps each transcript unambiguous.

The daemon owns the session, not the terminal. When you close the TUI, lose the SSH
connection, or kill the client process, the daemon keeps running the active turn and keeps
appending events. Reconnect later and the client catches up from the last event it rendered.
Nothing in the conversation depends on a client staying alive.

## One append-only event log

Each session has its own log, split into numbered segment files:

```text
sessions/<session-id>/events-000001.jsonl
```

Every line is one event envelope. An envelope carries an id, the session id, a monotonic
sequence number, optional causation and correlation ids, a timestamp, and the event itself.
The sequence starts at 1 and increases by exactly one. A gap is a storage error, not a
missing detail to paper over.

The log is append-only and is the only source of truth. Messages, turn boundaries, context
builds, approvals, memory writes, compactions, and resets are all events. Nothing is
overwritten and nothing is deleted when history is compacted. A compaction records which
earlier events it hides; the original events remain readable.

The event set is closed but forward-compatible on read. A reader that meets an event kind it
does not know skips that line, counts it, and continues. This lets an older client open a
newer session without corrupting the rest of the transcript.

Event data is written and flushed before it is pushed to a client. What you see on screen is
therefore always a subset of what is on disk, never ahead of it.

## A rebuildable index

A SQLite database in WAL mode indexes the events for fast listing, search, and page loads. It
is a derived view, not a second source of truth. On startup the daemon checks each session's
sequence number against the log, truncates an incomplete trailing line, and rebuilds missing
index rows. If the index is lost or suspected stale, it can be rebuilt from the logs alone.

Because the log is authoritative, removing the database does not lose a conversation. It
costs a rebuild, not data.

## Surface projection

The model never reads the raw event stream. It reads a surface: the ordered messages that
should be visible in a request. Projection is a pure function of the events:

- It starts after the last reset or branch cut.
- A compaction advances the cut and hides exactly the events it claims to hide.
- Events marked as display-only stay out of the surface.
- A tool result is only valid next to the tool call it answers; a half-hidden tool pair is a
  boundary error, not something to repair silently.
- The result carries a hash of the provider-visible shape.

The same events always produce byte-identical output and the same hash. That property is what
makes replay, prefix reuse, and debugging trustworthy.

## Turns

A turn moves through a small state machine:

```text
pending -> building context -> waiting on the model -> waiting on a tool -> completed
```

Any step can end as cancelled or failed. Each transition corresponds to an event, so the
database can never disagree with the log about how a turn ended.

While the model streams, text deltas are appended as events and pushed to the client as they
are persisted. A tool call starts a tool round: the call is recorded, the tool runs, its result
is written as a tool message, and the model is asked again with that result. Tool rounds are
budgeted; a turn that exceeds the round limit ends with a budget error instead of looping
forever.

A turn budget (`budget`) bounds one turn. A session budget (`session_budget`) bounds the whole
session: input tokens, output tokens, tool calls, and active model-call wall time accumulate
across every turn, and a positive limit for any of them is enforced, not advisory. Reaching one
ends the turn with `budget_exceeded`. Omit a dimension or set it to zero to leave it unlimited.

The check runs at four points — before the turn builds its context, before each model call,
before each tool dispatch, and after each call is accounted for — so the session stops at the
next checkpoint rather than mid-stream. One call may therefore overshoot by up to its own
output cap, after which no further call is made. A session's limits are lifetime totals: they
do not reset daily or monthly, so raising the limit or starting a new session is how you
continue. At 80% of any limit the daemon emits a `session.warning` notice before the hard stop.

Because these limits used to warn only, an agent that already configured `session_budget`
begins enforcing them at the next turn checkpoint after upgrading.

Context is frozen for the duration of a turn. Editing configuration or memory mid-turn
affects the next turn, not the one in flight. A context-build event records the hashes and
segment metadata used for the request, so you can answer later why a prefix was or was not
reused.

Starting a turn is idempotent within a short window: retrying with the same idempotency key
returns the original turn instead of creating a second one.

## Replay and attach

`rsia session attach` replays a session from its events. By default it starts at sequence 1,
so you see the transcript from the beginning, in order, exactly as it was recorded. With
`--from-seq` it resumes at a later point, which is how a reconnecting client avoids
re-rendering what it already has.

Replay reads the original events, not the projected surface. Compaction, reset, and branch
cuts affect what the model sees; they do not remove what replay can show.

```bash
rsia session list
rsia session list --all
rsia session attach <id>
rsia session attach <id> --from-seq 42
```

`session list` hides archived sessions by default; `--all` includes them. Attach is read-only
and follows the live session while the connection is open.

## Removing and restoring a session

Removal is archival, not deletion. `rsia session rm` marks the session archived, leaves every
event and file in place, and refuses while the session has an active turn. `rsia session
restore` clears the archived mark. It does not rebuild attachments or reopen clients; it makes
the session visible and usable again.

```bash
rsia session rm <id>
rsia session restore <id>
```

Since the archive state is itself recorded, restoring a session and rebuilding the index still
yields the same status. There is no window in which the database and the log tell different
stories.
