---
name: dotprogress
description: >
  Append-only progress logging (Dot Progress). Use after meaningful sessions that
  change specs, architecture, APIs, conventions, or roadmap work — or when recording
  a bug fix or regression. Entries are immutable; never edit committed entries.
paths:
  - ".progress/**/*.md"
  - "ROADMAP.md"
  - "**/ROADMAP.md"
  - "**/.progress/**/*.md"
---

# Progress log (DotProgress)

## Select the roadmap before any other step

Accept one optional standalone `map:<path>` anywhere in the invocation. Remove it before parsing the remaining arguments. Without it preserve the original single-roadmap workflow. With it the following rules override all default paths and repository-wide actions below.

1. Resolve from the target Git worktree top level, even when invoked in a subdirectory or installed globally. `map:sleepi` selects `sleepi/ROADMAP.md`, `map:sub/folder` selects `sub/folder/ROADMAP.md`. Require an existing regular roadmap. Each slash-separated component must match `[A-Za-z0-9_-][A-Za-z0-9_.-]*` exactly, including case. Reject duplicates, conflicting explicit paths, symlinks, nested checkouts, missing maps and escapes before writes. Never search or fall back to root. Revalidate output paths and scope after switching worktrees or resuming.
2. Read root and applicable nested instructions. Keep Git, remotes, issue destination, shared templates and workspace tooling at repository scope. Resolve PRD, roadmap, state and its hash, decisions, .progress counters, fix ledgers, audits, QA, feedback and exit reports under the selected directory. Include the exact selector in reports, goals, handoffs and every child skill invocation, including retries and reviews. Stop if a child cannot honor it.
3. Scope traversal, eligibility, counts, evidence and issue mutations to that map. Use `[map:sleepi] [P00-S01]` style titles with the actual selector. Match the complete map and ID, never a bare phase or a substring. Root runs exclude tagged submap issues. Verify legacy mappings by explicit URL and ownership before adoption. Treat sibling dependencies as read-only links.
4. Give concurrent writers distinct worktrees and branches, one writer per map. Check active ownership before starting. Stage explicit owned paths only. Coordinate shared files separately. Never reset, stash or publish another session's changes. Run product checks from the appropriate workspace with explicit package targets.

Read the shared .progress/README.md for format if needed. Allocate numbers only from the selected progress tree.

Implement [.progress/README.md](../../../.progress/README.md). Plan in [ROADMAP.md](../../../ROADMAP.md) (if present); record by **appending** a new file.

## Choose entry type

| Type | Subfolder | Prefix | Use when |
|------|-----------|--------|----------|
| Milestone | `.progress/milestone/` | `M{n}.{index}.` | Session advances a roadmap milestone |
| General | `.progress/general/` | `G{number}.` | Meaningful work not tied to a milestone |
| Fix | `.progress/fixes/` | `F{number}.` | Bug fix or regression repair |

Entries live in type subfolders; `README.md` stays at the `.progress/` root. Counters are global per prefix, not per subfolder.

## Workflow

1. Decide type (milestone vs general vs fix).
2. List existing files for that prefix in its subfolder and pick the **next** index (three-digit milestone) or **six-digit** number (`G`/`F`).
3. Copy the entry template from `.progress/README.md`.
4. Set `milestone` frontmatter: roadmap short form, `General`, or `Fix`.
5. If available, include optional flat OKF metadata in frontmatter. For OKF compliance, set `type` at minimum, then add other fields (`okf_class`, `okf_capability`, `model`, `harness`, `skills`, token/cost/duration fields, `run_id`) when available.
6. Write Summary, Changes, Decisions, Follow-ups, References.
7. If research metrics are unavailable, omit those fields rather than guessing values.
8. **Never** edit, rename, or delete a committed progress file — add a new entry instead.

## Quick numbering

```bash
ls .progress/milestone/M000.*.md   # milestone M0 — next three-digit index
ls .progress/general/G*.md         # general — next six-digit G00000n
ls .progress/fixes/F*.md           # fix — next six-digit F00000n
```

Skip entries only for trivial typos with zero design impact.
