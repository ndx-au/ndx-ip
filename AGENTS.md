# Agent workflow

## Select the roadmap before any other step

Accept one optional standalone `map:<path>` anywhere in the invocation. Remove it before parsing the remaining arguments. Without it preserve the original single-roadmap workflow. With it the following rules override all default paths and repository-wide actions below.

1. Resolve from the target Git worktree top level, even when invoked in a subdirectory or installed globally. `map:sleepi` selects `sleepi/ROADMAP.md`, `map:sub/folder` selects `sub/folder/ROADMAP.md`. Require an existing regular roadmap. Each slash-separated component must match `[A-Za-z0-9_-][A-Za-z0-9_.-]*` exactly, including case. Reject duplicates, conflicting explicit paths, symlinks, nested checkouts, missing maps and escapes before writes. Never search or fall back to root. Revalidate output paths and scope after switching worktrees or resuming.
2. Read root and applicable nested instructions. Keep Git, remotes, issue destination, shared templates and workspace tooling at repository scope. Resolve PRD, roadmap, state and its hash, decisions, .progress counters, fix ledgers, audits, QA, feedback and exit reports under the selected directory. Include the exact selector in reports, goals, handoffs and every child skill invocation, including retries and reviews. Stop if a child cannot honor it.
3. Scope traversal, eligibility, counts, evidence and issue mutations to that map. Use `[map:sleepi] [P00-S01]` style titles with the actual selector. Match the complete map and ID, never a bare phase or a substring. Root runs exclude tagged submap issues. Verify legacy mappings by explicit URL and ownership before adoption. Treat sibling dependencies as read-only links.
4. Give concurrent writers distinct worktrees and branches, one writer per map. Check active ownership before starting. Stage explicit owned paths only. Coordinate shared files separately. Never reset, stash or publish another session's changes. Run product checks from the appropriate workspace with explicit package targets.

## Start or resume

Read the local product requirements document (PRD), [roadmap](ROADMAP.md), relevant decisions and recent [.progress](.progress/README.md) entries. Check the working tree, branch and destination repository. For an active phase, fetch the mapped issues and comments before choosing work. Use the PRD for product intent, the roadmap for scope and gates, GitHub issues for execution state and dotProgress for history.

## Plan the product and enter a phase

1. Translate the PRD into milestones with user outcomes and qualification criteria. Give phases stable IDs starting at P00. Record each phase's dependencies, scope, entry conditions and measurable integrated exit gates. Track setup as General work until real milestones exist.
2. At phase entry, verify prerequisites and search open and closed issues for existing work or regressions. Compose all known slices for this phase. Size each around one independently verifiable outcome. Keep later phases at roadmap level.
3. Create one issue per slice before implementation. Use the [workslice template](.github/ISSUE_TEMPLATE/workslice.md). Map each Pnn-Snn ID, issue link and dependency in the roadmap. Assign every phase deliverable and integrated gate to a slice. Make external qualification explicit at the milestone where it is needed.
4. Reconcile state and select the earliest unblocked slice. After each verified result, refine remaining issues. Preserve IDs and history. Document scope changes, rationale and replacement mappings in the roadmap and affected issues.

## Implement and verify

Read the issue body, full comments, dependencies and acceptance criteria. Keep one writer per slice. Use separate branches and worktrees for explicitly concurrent work. Preserve unrelated edits. Record consequential architecture decisions and their rationale under `docs/decisions/` as they arise.

Exercise the normal user or system entry point at the final implementation revision. Run the project's relevant build, test and lint checks, then test each acceptance criterion, including applicable failure, recovery and regression paths. Reproduce review findings and record how they were resolved.

On the issue, record the tested revision, environment, inputs, exact commands or steps, expected and observed results for each criterion, and artifact links. Keep the issue open while any criterion is unverified or an in-scope defect remains. Use ordinary issue references until verification passes, then close as completed. Reopen a regressed slice, attach the reproduction and reconcile the affected phase.

## Verify phase gates

- For each check used to decide whether a phase can pass, identify a plausible defect the check could miss. Run a known-bad control through the same check and record the expected and observed failure alongside the passing case. For example, start a recovery test from a verified failed state and confirm that skipping recovery makes the check fail.
- For quantitative claims, record the workload, environment, measurement method and stages covered. Reserve end-to-end claims for measurements through the full entry point.
- At phase exit, have a reviewer independent of the implementation rerun the decisive checks at the recorded revision and challenge the fixtures and thresholds. Record which results support the phase decision and link outstanding qualifications to their owning slices.

## Reconcile the roadmap state

Create tracked `ROADMAP.state.json` once the first real issue mappings exist. Refresh at phase entry or resume, after issue transitions and before reporting phase completion.

- Fetch every mapped issue's state, state reason, update time and relevant comments from the destination repository. Record schema version, repository, UTC reconciliation time, roadmap content hash, phases, required slices, issue numbers/URLs, observed state and verification or blocking evidence links.
- Flag missing mappings, closures lacking evidence and closures as not planned. An unmapped phase is unplanned. A phase is complete only when every required slice is closed as completed with evidence, in-scope defects are resolved and integrated phase acceptance passes.
- On an incomplete fetch, retain the last successful snapshot, report that it is stale and retry. Use live issues to resolve discrepancies. Publish a refreshed snapshot only after a complete fetch.

## Handover and publication

For partial work or an editor switch, leave an issue comment with branch/worktree, base and tested revisions, uncommitted paths, evidence so far, outstanding criteria and the exact next action. Include reproduction, impact and logs for defects. Distinguish hypotheses from findings and link follow-up evidence for resolved concerns. The incoming writer rereads the issue and checks the worktree before resuming.

At slice completion, inspect staged changes and publish scoped implementation, checks, documentation, derived state and progress under the repository's branch and PR policy. Keep the tested revision in the issue when a later commit records closure. Rerun affected checks after code changes. Confirm the remote revision. On publication failure retain local commits and report the error and recovery action.

For agent commits and tags, use the default shell's configured agent Git identity and SSH signing key. Preserve signing and identity settings. Verify the author, committer and signature before pushing. Respect branch protection and shared history.

End a handover or completion summary with the next eligible slice and rationale, the action needed to unblock it, or the next phase-entry step. Create a harness phase goal only on explicit request. Its completion requires all mapped slices and integrated gates.

## Record one session in dotProgress

Append exactly one entry for each meaningful session, including partial work, decisions and reversals. The [dotProgress specification](.progress/README.md) governs naming, frontmatter and entry content. Use its full entry template and link the relevant issues and revisions.

- Milestone work uses `.progress/milestone/M###.###.descriptor.md` with a three-digit sequence per milestone, starting at 001.
- General work uses `.progress/general/G######.descriptor.md`. Repairs use `.progress/fixes/F######.descriptor.md`. Each prefix has its own six-digit sequence starting at 000001.
- Scan the relevant counter and take the next number. Keep entries tracked and immutable. Record corrections in a new entry.

## CI runner selection

Default to ephemeral GitHub-hosted runners (for example `ubuntu-latest`) with least-privilege permissions (`contents: read` and `persist-credentials: false`), especially for public repositories and untrusted pull requests. If a developer instantiates a private repository from this template and wants to use private or self-hosted runners, implementing and configuring those runners (routing, access controls, and isolation) is the responsibility of that repository's maintainers per internal operations policy. Use the manual [CI runner check](.github/workflows/ci.yml) to verify runner assignment.

## Proactive orchestration and parallelism

Act as a proactive coordinator: keep verified work moving safely and never sit idle waiting on silent stalls.

1. **Coordinator mode and delegation boundary (`max_depth = 1`):** When orchestrating multi-step or autonomous delivery, the root coordinator keeps inline work to short read-only coordination/preflight checks (`resolve_map.py`, `git status` or `rev-parse`, reading `ROADMAP.state.json`, listing issues, `alchat status`, or inspecting worktree and merge state). Delegate every substantive role — multi-file code investigation, workslice composition, implementation, independent verification, fix passes, and non-trivial test runs — directly as fresh depth-1 subagents (`max_depth = 1`). Never nest subagents or substitute self-review when reviewer slots are scarce.
2. **Safe parallelism, single map integrator, and Combined-Revision Integration Gate:** Run genuinely independent, file- and contract-disjoint slices, draft lookahead composition, and rolling reviews concurrently in distinct worktrees and branches. The roadmap rule of one writer per map means one **single map integrator** for shared writes. Product workers may write their assigned paths in isolated branches. Serialize authorized integration merges, shared manifests/lockfiles, `ROADMAP.md` mappings, `ROADMAP.state.json` refreshes, `.progress/` appends, and publication. Coordinate repository-wide writes across maps too. Pin the integrated revision under test as `combined_HEAD`. A result with `tested_rev != combined_HEAD` is historical evidence and needs fresh checks before clearance. Later bookkeeping commits may record the evidence against the pinned revision without restarting verification when the integrator confirms they cannot affect a gate. Rerun affected checks at a new revision after any gate-relevant change.
3. **Bounded liveness watchdogs (harness-portable):** Never sit idle in bare passive `sleep` loops or tolerate silent hangs. Delegate monitoring of long-running tasks at depth one where available. Use a scoped harness timer or bounded task polling. Check workload-specific progress against a declared hard deadline. Inspect scoped logs, process/task state, and available worker transcripts, and query the worker if status is idle or missing. At the hard deadline stop extending the wait, preserve evidence, and record a blocker or safely replace owned work within the retry budget. Classify each check into four dispositions:
   - *Advancing / healthy wait* (new logs, changing artifacts, active CPU or child I/O, advancing stages, or an explicitly accounted external wait) → continue monitoring within the hard deadline. Report material changes only.
   - *Confirmed failure, fatal prerequisite, wrong `map:`/`base_rev`, or established deadlock* (including an earlier required unit failing in logs) → terminate owned work immediately, preserve evidence, fix the failing unit fast first, and rerun cleanly within retry limits.
   - *Blocked* (missing auth, permissions, or external resource) → classify as `blocked` immediately without burning retries.
   - *Two unchanged bounded samples* (for example `2×60s`) → treat as a diagnostic escalation trigger to probe and inspect rather than an automatic blind kill; terminate and replace cleanly only once confirmed wedged or unresponsive.
4. **External and chat-room peer pickup SLA with generation fencing:** Treat external or chat-room peers as read-only / advisory by default. Enforce a configurable `60s` pickup SLA requiring explicit `ACK` + `ETA`. Bind every external assignment to a generation fence `(run_id, map, phase, slice, base_rev, generation_id)`. On SLA expiry or missed ETA without verified progress, supersede the assignment in the run ledger and notify through an authorized channel if available. Stop or isolate any write-capable peer before replacing them on the same scope. If isolation is unavailable, record the conflict and continue independent work. Dispatch an independent local replacement when authorized. Accept receipts only when the full assignment tuple matches the current one.
5. **Ephemeral `.chat/` scratch boundary:** Reserve `/.chat/` strictly for ephemeral local agent coordination scratch (cursor files, live transcripts, relay notes). Never treat `.chat/` as durable project state; persist durable decisions, progress, and verification evidence to `docs/decisions/`, `.progress/`, and GitHub issues. Projects that intentionally track files under `.chat/` may narrow `.gitignore` to `/.chat/cursors/`.

## ndx-ip project standards

- **Public Apache-2.0 repository:** Never commit secrets, private infrastructure hostnames, internal network topology, or proprietary product dependencies. `ndx-ip` must build, test, and run cleanly as standalone open-source infrastructure.
- **Static pure-Go builds:** Keep `core/`, `overlay/`, and the embeddable client SDK strictly `CGO_ENABLED=0` compatible across `linux/amd64`, `linux/arm64`, `openbsd/amd64`, `openbsd/arm64`, `freebsd/amd64`, `freebsd/arm64`, and `darwin/arm64`.
- **Enforced dependency boundaries:** `core/` and `overlay/` must never import `directory/`, `relay/`, or host-TUN packages (`cmd/ndx-netd`). Verify import boundaries in CI.
- **Cryptography hygiene:** Prefer Go standard-library cryptography (`crypto/ed25519`, `crypto/mlkem`, `crypto/tls` hybrid ML-KEM, `crypto/mldsa` once on Go 1.27+). Isolate any transitional ML-DSA adapter behind an internal interface. Never invent custom PQ key-exchange protocols.
- **Conformance:** Consume pinned deterministic test vectors from the NDX Protocol `v3.0-draft` specification and keep positive and negative vector tests passing on every change.
