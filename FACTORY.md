# FACTORY.md: a three-seat dark factory on BAND

## What it is
This is a three-seat software factory that runs inside one Band Desktop room. For each stage, a
human posts one dispatch message that names that stage's specification file. After that, the
seats plan, build, verify and report.

| Seat | Harness | Model | Effort | Owns | Never does |
|---|---|---|---|---|---|
| coordinator | Claude Code | Claude Sonnet 5 | medium | Splitting each stage into work items, the work board, handoffs, the watchdog, the stage report | Write product code |
| builder | Claude Code | Claude Sonnet 5 | medium | Code, tests, Dockerfile, RUN.md for one work item at a time; commits | Pass its own work |
| checker | Claude Code | Claude Sonnet 5 | medium | Independent re-verification: clean checkout, build, harness, its own spec probes | Edit product code |

All seats use permission mode Auto and the same working directory (this repository). The
mandates are `mandates/coordinator.md`, `mandates/builder.md` and `mandates/checker.md`. They
describe only process (ownership, intake, handoff, rejection rules) and say nothing about the task.

## How work flows
1. The human posts a dispatch to @coordinator with the stage number, that stage's spec path, the
   result repo and the check command. There is one dispatch per stage, sent only after the
   previous stage's report.
2. The coordinator opens only the spec named in the current dispatch. It splits the spec into
   items and hands each item to @builder with the full requirement text pasted in.
3. The builder implements the item, commits it, and hands it to @checker with the commit hash,
   the commands it ran and their real output.
4. The coordinator runs the harness itself on that commit. The checker then verifies the same
   commit from a clean `git archive` export: a fresh Docker build, the harness, and its own probes
   of the spec beyond the harness sample. It sends PASS to the coordinator, or FAIL to the builder
   with a reproduction, the spec clause, the observed output and the expected output.
5. When every item has a PASS, the coordinator freezes the folder and posts the stage report. The
   next stage starts from a copy of the previous stage folder.
6. Watchdog: no seat waits silently. If an assigned seat posts nothing and changes nothing for
   20 minutes, the coordinator mentions it again with the complete handoff.

## Design choices and why
- **Three seats, strict separation.** The builder can never approve its own work. Only the
  checker passes work, and the coordinator never writes code.
- **Clean-checkout verification.** The checker builds from `git archive` of the named commit,
  not from the builder's working tree, so uncommitted files cannot make a check pass.
- **Probing beyond the harness.** The harness sample passed on every buggy commit below. All
  three defects were found by the checker reading the spec and writing its own reproductions.
- **Full requirement text in every handoff.** Each handoff stands on its own, and the room log
  shows exactly what each seat was asked to do.
- **Spec gating by dispatch.** One dispatch per stage, and the coordinator reads only the
  dispatched spec, so no later spec reaches the room before the earlier folder is final.
- **Medium effort, one model.** All seats run Sonnet 5 at medium reasoning effort to keep usage
  low. Independence comes from separate seats, separate context and clean-checkout checks.

## How it caught bad work
Each defect followed the same loop: checker FAIL with a reproduction, coordinator opens a fix
task with the spec clause, builder fixes, coordinator re-runs the harness, checker re-verifies.
- **Stage 1:** no defects; the checker passed it on first review.
- **Stage 2:** plan version selection did not retry non-oldest closing versions within the running
  slot budget, and it missed free upgrades. Fixed in `0098fe3`.
- **Stage 3:** `search_close` returned the first closing set that depth-first search reached
  instead of the smallest one. Fixed in `b3bbf7b` (breadth-first by size).
- **Stage 4:** `core_dispatch` counted failed or refused requests as "accepted". This corrupted
  the `known` / `as_of` historical cutoff for retroactive reads. The harness passed on `67643e7`;
  the checker found it, and it was fixed in `8da5a7c`.

## Measured cost and time
Times are Vilnius time, Dec 20 2026.

| Stage | Dispatched | Final | Final commit |
|---|---|---|---|
| 1 | 10:48 | 11:10 | `650d9bf` |
| 2 | 11:17 | 11:43 | `0098fe3` |
| 3 | 11:49 | 12:14 | `b3bbf7b` |
| 4 | 12:21 | 22:08 (see below) | `8da5a7c` |

Stages 1 to 3 each took 22 to 26 minutes of wall time. Stage 4's wall time is dominated by two
waits for the account's usage limit to reset; its active work was about 60 minutes (12:21–12:45, 16:54–17:20, 21:58–22:08).

- Model spend: all seats on one Claude subscription; Band shows $64.09 of model spend for the room. Token counts are in `usage.json`
  (`harness usage`). It counts every seat session on this workspace, including the earlier
  practice attempts, and excludes one operator session that was not a seat.
- Hardware: MacBook Air (Apple silicon) with Docker Desktop.

## Human input in the submitted room (full disclosure)
Besides the four stage dispatches, the room has two more human messages, both caused by the
Claude account's usage limit stopping every seat at once:
1. **16:54, stage 4 dispatch re-sent.** At 12:45 the seats hit the usage limit mid-stage. While
   the operator reset the repository for a planned fresh run, the builder's uncommitted stage-4
   draft was deleted, and that plan was then dropped. The stage 4 dispatch was posted again with a
   note that the draft was lost. Its content is otherwise identical to the 12:21 dispatch.
2. **21:58, resume note.** At 17:20, right after the checker's FAIL on `67643e7`, the seats hit
   the limit again. After the reset, the operator posted one line: the limit has reset, so resume
   where you stopped, with no other change.

Neither message contained requirements, hints, approvals or debugging help. The fix in `8da5a7c`
came from the checker's own reproduction.

## What we tried that failed
- **All seats on Gemini through Antigravity:** the free quota ran out during practice.
- **Builder on OpenCode with a free DeepSeek model:** a builder process hung, a duplicate builder
  instance committed in parallel, and the free usage limit was later reached mid-run.
- **Coordinator on Claude Haiku 4.5:** Claude Code's auto permission mode does not support it,
  so the seat errored at start.
- **One dispatch with all four specs:** the coordinator read every spec up front. We changed the
  coordinator mandate to read only the dispatched spec, and moved to one dispatch per stage.
- **One account for all seats:** three Sonnet seats share one subscription's usage window, which
  is what caused both stage 4 stalls. A next version would give the checker its own budget.

## Standing context outside mandates/
The Claude Code seats inherit the operator's `~/.claude`. It holds the plugins `band-peer@jam`
(Band's own) and `paddle@claude-community` (unrelated to this task), plus the command file
`commands/jam.md`. The global `effortLevel` is xhigh, and Band overrides it per seat to medium.
There is no global CLAUDE.md, no skills and no memory. Memory for this repository was empty at
the start of the run.

## Stand it up yourself
1. Install Band Desktop, Docker Desktop, Python 3.12+ and Claude Code (signed in).
2. In Band, open Agents and create three agents named coordinator, builder and checker. Set each
   one to runtime Claude Code, model Sonnet 5, reasoning effort medium and permission mode Auto.
   Set the working directory to the absolute path of your result repository. Paste the matching
   `mandates/*.md` body into Instructions.
3. Open Rooms, create a new room and add all three seats.
4. For each stage N, post one dispatch to @coordinator naming only `stage-N.md`, the result repo
   and the check command (`--stage N`). Wait for the stage report before sending the next one.
