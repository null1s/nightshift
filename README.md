# Dark Factory: exposure track

This is an entry for the Starfield Labs × BAND Dark Factory Hackathon. A three-seat Band room
(coordinator, builder and checker, all on Claude Code with Claude Sonnet 5 at medium effort)
built the exposure-track service in four stages. A human dispatched each stage and wrote no code.

## Result
All four stages are final, and each passed the harness and an independent checker review.

| Stage | Folder | Final commit | Harness |
|---|---|---|---|
| 1 | `stage-1/` | `650d9bf` | stage 1 pass |
| 2 | `stage-2/` | `0098fe3` | stages 1–2 pass |
| 3 | `stage-3/` | `b3bbf7b` | stages 1–3 pass |
| 4 | `stage-4/` | `8da5a7c` | stages 1–4 pass |

The checker caught three spec defects that the harness sample did not catch, in stages 2, 3 and
4. The builder fixed each one before its stage was declared final.

## What is here
- `FACTORY.md`: how the factory works, why it is built this way, what it caught, its cost and
  time, and a full disclosure of every human message in the room.
- `mandates/`: the three seats' instructions (process only, nothing task-specific).
- `stage-1/` … `stage-4/`: one folder per stage, each with its own `Dockerfile`, `RUN.md` and source.
- `room.json`: the full Band session, downloaded unchanged.
- `usage.json`: token usage from `harness usage`.

## Run a stage
Each `stage-N/RUN.md` gives the exact build and run commands for that stage's Docker image.
