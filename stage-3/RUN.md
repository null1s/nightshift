# Exposure — Stage 3

A single-process HTTP service implementing `challenges/exposure/spec/stage-3.md` (which
extends stage-1 and stage-2), written in pure Python 3 standard library (no third-party
dependencies, so the image needs no network access at build or run time beyond pulling
the base image).

## Build and run

```sh
docker build -t exposure-stage3 .
docker run --rm -p 8080:8080 -e PORT=8080 exposure-stage3
```

The service listens on `$PORT` (default `8080`) and answers `GET /health` with `200`
once ready. The operations dashboard is served at `GET /dashboard` (no token needed to
load the page itself).

```sh
curl http://localhost:8080/health
```

## Notes

- A release may declare `requires` (other packages of its ecosystem and a version range);
  exposures gain `via`, the top-level packages that bring the vulnerable one in.
- A plan's upgrades of one deployment are carried out together: every requirement on or of
  an upgraded package must hold afterwards, and a plan may add a whole *set* of upgrades
  for one deployment in one step when no single upgrade alone would keep every requirement
  holding.
- `GET /exposures`, `GET /summary` and `GET /deployments/{id}` accept `as_of` to read the
  fleet as it stood at the end of an earlier day.
- `POST /_test/import` accepts this service's own export, a stage-2 export, or a stage-1
  export (every package becomes/stays what it was; old idempotency keys still replay their
  original response; `as_of` cannot read before the day such an import lands).
- Ecosystems, slot-sharing, yanks, freezes and the dashboard carry over unchanged from
  stage-2.
- State is kept in memory and persisted to an append-only log under `/app/data` inside
  the container, fsynced before each response, so it survives a restart of the same
  container (including an ungraceful kill). `POST /_test/reset` and `POST /_test/import`
  compact the log to a single record.
- No outbound network access is used or required at runtime.
