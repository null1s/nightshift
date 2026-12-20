# Exposure — Stage 4 (final)

A single-process HTTP service implementing `challenges/exposure/spec/stage-4.md` (which
extends stages 1-3), written in pure Python 3 standard library (no third-party
dependencies, so the image needs no network access at build or run time beyond pulling
the base image).

## Build and run

```sh
docker build -t exposure-stage4 .
docker run --rm -p 8080:8080 -e PORT=8080 exposure-stage4
```

The service listens on `$PORT` (default `8080`) and answers `GET /health` with `200`
once ready. The operations dashboard is served at `GET /dashboard` (no token needed to
load the page itself).

```sh
curl http://localhost:8080/health
```

## Notes

- A feed may amend (`POST /advisories/{id}/amendments`) or withdraw
  (`POST /advisories/{id}/withdrawal`) an advisory, and may flag an exploit with `since`
  to report it was exploited from an earlier day. Amending, withdrawing or flagging a
  withdrawn advisory is `409 withdrawn`.
- A scan may be dated up to 14 days behind the highest accepted day (`409 stale_time`
  beyond that). Because what a deployment ran and what an advisory covered can each
  change for a day already in the past, exposure existence, `opened_day`, `fix_by` and
  `via` are derived fresh at read time from the full scan and advisory-revision history
  — never tracked as a simple incrementally-updated flag — so a late scan or an amendment
  correctly rewrites what earlier days show.
- `GET /exposures` and `GET /summary` accept `known` together with `as_of`, to read a day
  as the service knew it at an earlier point (before some later-arriving information,
  such as a late scan, was accepted).
- `POST /acceptances` lets a team (or ops) accept an exposure's risk until a day; an
  accepted exposure is never `overdue`, carries no weight, and is left off a plan's
  candidate list for that day.
- `POST /_test/import` accepts this service's own export, or one from stage-1, stage-2 or
  stage-3 (every package becomes/stays what it was; `as_of`/`known` cannot read before the
  day such an import lands).
- Ecosystems, requirements/`via`, slot-sharing, yanks, freezes and the dashboard carry
  over unchanged from earlier stages.
- State is kept in memory and persisted to an append-only log under `/app/data` inside
  the container, fsynced before each response, so it survives a restart of the same
  container (including an ungraceful kill). `POST /_test/reset` and `POST /_test/import`
  compact the log to a single record.
- No outbound network access is used or required at runtime.
