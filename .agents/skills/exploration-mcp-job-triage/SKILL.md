---
name: exploration-mcp-job-triage
description: Diagnose a delayed or uncertain Exploration C2 MCP job from its durable record, queue stage, route, beacon proof of life, and output; cancel only when requested and still queued.
---

# Diagnose an Exploration MCP job

Use this skill when an operator asks why a job has no result, whether it can be cancelled, or what a delayed receipt proves. Follow [the operator workflow](../exploration-mcp-operator/SKILL.md) for server identity and route selection. A diagnosis is read-only unless the operator also asks to cancel or retry.

1. Get the exact `job_id` from the receipt or `list_jobs` cursor. Call `get_job` with an explicit `response_timeout_seconds` appropriate to the command and record `state`, `operation`, `queue_phase`, `phase_age_seconds`, `phase_wait_status`, `resolved_listener_hash`, and `response_outlook`. If no durable record exists, report that separately from a queued job; do not infer that the beacon failed.
2. For a session command, take `beacon_hash` from the original submission receipt or the operator's recorded request and compare its resolved route with `list_sessions(include_history=true)`. `get_job` does not currently return the beacon hash; if that context is missing, use its own route diagnostics and report that the target cannot be independently matched. Record `proof_age_seconds` and `liveness`; where the expected sleep is known, set `expected_checkin_seconds` and `missed_proofs`. `suspected_lost` is a missed proof, not proof of death. A different currently visible route does not redirect an existing job.
3. If the job is `queued` in `server_queue`, it has not left the TeamServer queue. If it is `dequeued`, it left that queue but beacon receipt and execution are unconfirmed. `phase_wait_status=overdue` and `response_outlook=unlikely_while_stale` are diagnostics, not terminal states. A later response may still arrive. Recheck the same ID after a route or liveness change rather than submitting a duplicate.
4. If the job is terminal, read `read_job_output` from offset zero through `complete`, following `next_offset`. Preserve base64 for binary output; use `cp1252` only if Windows text fails UTF-8 decoding. `succeeded` means a response arrived without a module-reported error; interpret the output to decide whether the requested action succeeded.

If the operator requests cancellation, call `cancel_job` only after confirming `queue_phase=server_queue`, then verify the returned `cancelled` state. A refusal after dequeue leaves the outcome uncertain and is not evidence that the beacon stopped. If a submission response was lost, follow an existing durable record; only when no record exists may a retry use the same `job_id` and identical arguments. Never resubmit a command just because its diagnostic timeout elapsed.

Report the job ID, durable state, queue stage, recorded route, proof age, what is known about delivery, whether cancellation is possible, and the next observation that could resolve uncertainty. For a lab check, compare one completed job, one queued job on a stale session, and a cancellation of a job still in the server queue; do not create a delayed job on a production beacon merely to test this skill.
