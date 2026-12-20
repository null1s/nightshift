# Exposure — Stage 1

A single-process HTTP service implementing `challenges/exposure/spec/stage-1.md`, written
in pure Python 3 standard library (no third-party dependencies, so the image needs no
network access at build or run time beyond pulling the base image).

## Build and run

```sh
docker build -t exposure-stage1 .
docker run --rm -p 8080:8080 -e PORT=8080 exposure-stage1
```

The service listens on `$PORT` (default `8080`) and answers `GET /health` with `200`
once ready.

```sh
curl http://localhost:8080/health
```

## Notes

- State is kept in memory and persisted to an append-only log under `/app/data` inside
  the container, fsynced before each response, so it survives a restart of the same
  container (including an ungraceful kill). `POST /_test/reset` and `POST /_test/import`
  compact the log to a single record.
- No outbound network access is used or required at runtime.
