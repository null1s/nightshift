# Exposure — Stage 2

A single-process HTTP service implementing `challenges/exposure/spec/stage-2.md` (which
extends stage-1), written in pure Python 3 standard library (no third-party dependencies,
so the image needs no network access at build or run time beyond pulling the base image).

## Build and run

```sh
docker build -t exposure-stage2 .
docker run --rm -p 8080:8080 -e PORT=8080 exposure-stage2
```

The service listens on `$PORT` (default `8080`) and answers `GET /health` with `200`
once ready. The operations dashboard is served at `GET /dashboard` (no token needed to
load the page itself).

```sh
curl http://localhost:8080/health
```

## Notes

- Adds ecosystems (`plain`, `wren`, `heron`, `crane`) with their own version syntax and
  order, slot-sharing in plans for non-`plain` upgrades, `POST /yanks`, `POST /freezes`,
  and a self-contained browser dashboard at `/dashboard` (no external scripts/styles).
- `POST /_test/import` accepts both this service's own export and a document exported by
  the stage-1 service (every package becomes `plain`; old idempotency keys still replay
  their original response).
- State is kept in memory and persisted to an append-only log under `/app/data` inside
  the container, fsynced before each response, so it survives a restart of the same
  container (including an ungraceful kill). `POST /_test/reset` and `POST /_test/import`
  compact the log to a single record.
- No outbound network access is used or required at runtime.
