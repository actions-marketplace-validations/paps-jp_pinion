# AGENTS.md — guide for AI coding agents (and humans)

Pinion is an S3 compatible, MinIO compatible object storage server written in
Go. One binary is both the server (`pinion server`) and the client CLI.
Design rationale and roadmap: `docs/design-study.md`.

## Non-negotiable rules

1. **Clean room.** Never read, copy, or paraphrase MinIO server or `mc`
   source code (AGPLv3). Do not fetch it, do not ask for it, do not open it
   from the Go module cache. Behaviour is derived only from the public AWS S3
   documentation and from black-box observation of clients. Using the
   Apache-2.0 client SDKs (`aws-sdk-go-v2`, `minio-go`) **in tests** is fine.
   For reading MinIO's on-disk format, black-box observation of the files a
   running MinIO server writes is also allowed: run the released binary or
   image, write objects through S3, and inspect the resulting files. Keep the
   observation scripts and the findings (`docs/minio-format.md`) so the
   provenance of every format detail is recorded.
2. **License header.** Every source file starts with
   `// SPDX-License-Identifier: MIT OR Apache-2.0`.
3. **Zero runtime dependencies.** Production code uses only the Go standard
   library. Third-party modules are allowed in `_test.go` files only.
4. **Contracts are stable:** S3 error codes (`internal/s3err`), CLI exit codes
   (0 ok, 1 error, 2 usage), `--output json` field names, environment
   variables, and the on-disk format. Add fields; never rename or remove them.
5. **On-disk format is versioned** (single drives write format v3 with the on-disk key index, v4 while the meta log is in use and v3 again after a clean stop; erasure pools v3, deployments with several pools v4 plus `.pinion.sys/pools.json` — `topology.FormatVersion` = 4 is the newest readable; object `metaVersion` = 2, 3 for metadata holding inline data, 4 when a version's shard files use the CRC-32C block hash (`objmeta.MetaVersion` = 4 is the newest readable); v1 drives are upgraded in place and v1 metadata stays readable).
   Readers refuse newer versions. Any format change needs a version bump and a
   migration plan.
6. **Never commit data on a failed body.** Storage backends read the body to
   EOF before committing; integrity checks surface as read errors.

## Layout

| Path | Purpose |
|---|---|
| `cmd/pinion` | entry point |
| `internal/cli` | CLI commands (`server`, `mb`, `ls`, `cp`, `rm`, `rb`, `cat`, `stat`, `alias`, `wait`, `version`) |
| `internal/server` | assembles a server from configuration (buckets, seed, backends) |
| `internal/s3` | S3 HTTP API: routing, handlers, XML |
| `internal/auth` | SigV4 verification and signing, aws-chunked decoding, body integrity |
| `internal/checksum` | CRC32/CRC32C/CRC64NVME/SHA1/SHA256 flexible checksums |
| `internal/storage` | object layer interfaces; `ClusterLayer` routes to sets and merges listings |
| `internal/storage/disk` | single-drive set backend (format v3; v4 while the meta log is in use) |
| `internal/storage/erasure` | erasure-coded set backend on N drives (format v3): quorum metadata, shard files, multipart |
| `internal/storage/objmeta` | meta.json model, versioning rules and the listing index shared by the backends |
| `internal/storage/storagebench` | benchmark suite shared by the backends (imported from `_test.go` only) |
| `internal/storage/drive` | `Drive` interface (file operations) and the local implementation |
| `internal/storage/drive` (remote.go) | drives of other nodes over the internal RPC; `Service` exposes local drives |
| `internal/rpc` | internal RPC: gRPC-compatible framing over HTTP/2 (TLS or h2c), HMAC-signed requests |
| `internal/proto` | minimal protobuf wire encoder/decoder; contracts in `proto/` |
| `internal/dlock` | distributed locks: majority leases with refresh and expiry |
| `internal/raft` | Raft consensus (PreVote, CheckQuorum, single-server membership changes, snapshots) as a deterministic core plus a node with file storage |
| `internal/clusterdir` | `pinion cluster init/join`: cluster CA, join tokens, node certificates (mutual TLS) |
| `internal/server` (cluster.go, meta.go) | distributed nodes: endpoints, RPC gate, peers, the metadata key-value store replicated with Raft |
| `internal/sse` | encrypted object format (AES-256-GCM packages, sealed data keys) |
| `internal/kms` | built-in KMS: master key from PINION_KMS_SECRET_KEY, HKDF-derived named keys |
| `internal/replication` | one-way replication to other S3 servers: targets, rules, persistent ordered queue, resync, replica verification |
| `internal/wasm` | WebAssembly 2.0 interpreter (decoder, validator/compiler, interpreter with fuel/memory/time limits, partial WASI preview 1); `TestSpec` runs the official core test suite from `testdata/spec.tar.gz` |
| `internal/plugin` | plugin manifests and runtimes: WASM (pooled instances, ABI v1) and gRPC (supervised child process, handshake, health, restart, circuit breaker); adapters to write hooks, GET transforms, notification targets and the external KMS |
| `sdk/go`, `sdk/ts`, `sdk/rust` | plugin SDKs (separate modules, each standard library only) and samples; every sample must pass `pinion plugin test` (`TestGoSDKExamples`, `TestTSSDKExamples`, `TestRustSDKExamples`; CI jobs sdk-go, sdk-ts, sdk-rust) |
| `internal/oidc` | OpenID Connect: discovery, JWKS, JWS verification (RSA, ECDSA, Ed25519), authorization code + PKCE; `oidctest` is a test IdP |
| `internal/kafka`, `internal/nats` | minimal producers for notifications (Kafka protocol with RecordBatch v2 and SASL; NATS with JetStream acks) |
| `internal/otel` | OpenTelemetry export over OTLP/HTTP protobuf: traces (W3C traceparent), metrics, audit logs |
| `internal/erasure` | Reed–Solomon codec over GF(2^8) and the bitrot-protected shard stream format |
| `internal/topology` | Cluster → Pool → Set → Drive data model, placement, `{1...N}` expansion |
| `internal/iam` | users, groups, service accounts, named policies, AWS policy evaluation; encrypted store |
| `internal/admin` | admin API `/pinion/admin/v1` (JSON, OpenAPI in `openapi.json`, copy in `docs/api/`) |
| `internal/migrate` | `pinion migrate` (plan/run/sync, `--versions all`) |
| `internal/lifecycle` | lifecycle rules (S3 XML) and the background scanner; trash preset |
| `internal/apply` | `pinion apply` / `diff` (declarative config) |
| `internal/yamlite` | YAML subset parser for pinion.yaml (stdlib only) |
| `internal/metrics` | Prometheus text exposition, disk usage per OS |
| `internal/notify` | bucket notifications: webhook targets, persistent queue, retries, DLQ, replay |
| `internal/hooks` | built-in write hooks (webhook) |
| `internal/plugin` | plugin manifest validation |
| `internal/mcp` | MCP server (stdio and Streamable HTTP at `/pinion/mcp`); the tools (`tools.go`) are shared by the CLI and the server. Write tools are `WriteOp`s: Plan with the agent's rights, Exec only after a person approves |
| `internal/approval` | approval requests that gate agent writes (expiry, rate limits, audit); stored sealed in the drive roots or the Raft metadata |
| `internal/search` | metadata search: query language (`tag.x=y size>1GB modified<7d key^p/ text:WORD`) and the runner over the in-memory listing index; `text:` terms are answered by a `TextSource` |
| `internal/textindex` | text search of contents: per-bucket enablement (bucket config `textIndex`), the queued feed of object contents to the search/v1 plugin, backfill, and the `TextSource` for `text:` |
| `plugins/search-text` | `pinion-search-text`, the bundled search/v1 plugin (separate module, standard library only): extraction (text, Markdown, HTML, JSON, Office, PDF; Office and PDF in a sandboxed worker process), N-gram index (`.ngp` v4: the extracted text, and the documents of bundles, JSON Lines a document a line, gzip too; imported N-grams, `.ngt`), checks against the text, relevance, snippets, document counts by day and group, `pinion search-text` CLI; `cd plugins/search-text && go test ./...`. `extract/cid` holds CID tables generated from Adobe's CMaps (BSD-3-Clause, `go run ./extract/internal/gencid`) |
| `plugins/kms-sakura` | `pinion-kms-sakura`, a kms/v1 plugin for the KMS of SAKURA Cloud (separate module, standard library only; not shipped in the archives or the image): seals each object's key with an intermediate key that a KMS key wraps over the service's REST API (the intermediate key is in memory only and is opened again by the KMS every `SAKURA_KMS_CACHE_TTL`; its wrapped form is in the plugin's data directory and in every sealed key), signing in as a service principal (RS256 JWT) or with an API key; `internal/sakuramock` is a mock of the API for tests; `cd plugins/kms-sakura && go test ./...` (`TestWithPinion` builds and starts a server) |
| `internal/ext` | extension points (backend registry, event sinks) — experimental |
| `internal/s3err` | S3 error codes with machine-readable hints |
| `internal/client` | minimal S3 client used by the CLI |

## Commands

```sh
go build -o bin/pinion ./cmd/pinion
go vet ./...
go test ./...              # unit + integration (AWS SDK, minio-go, CLI end-to-end)
go test -race ./...        # needs cgo; on Windows run it in Docker (golang image)
gofmt -l .                 # must print nothing
docker build -t pinion:dev .
(cd sdk/go && go test ./...)   # Go SDK (separate module); sdk/ts: npm test; sdk/rust: cargo test
(cd plugins/search-text && go test ./...)   # bundled text search plugin (separate module)
(cd plugins/kms-sakura && go test ./...)    # SAKURA Cloud KMS plugin (separate module)
scripts/s3-tests.sh        # ceph/s3-tests in Docker; update docs/compat.md with the result
go test -run '^$' -bench . -benchmem -count 6 ./internal/erasure/ ./internal/auth/ ./internal/storage/disk/ ./internal/storage/erasure/ ./internal/s3/
scripts/bench.sh           # warp load test in Docker (DRIVES=4 for an erasure set); see docs/performance.md
scripts/bench-compare.sh   # the same warp load on Pinion, SILO (MinIO), RustFS, Garage, SeaweedFS; also the bench workflow
```

Performance changes: run the Go benchmarks before and after with `-count 6`
and compare them with `benchstat`; put the numbers in the commit message or
CHANGELOG entry. The backend workloads live in `internal/storage/storagebench`
so both backends are measured the same way.

## How to add an S3 operation

1. Find the operation in the AWS S3 API Reference; note request/response
   XML, headers and error codes.
2. Route it in `internal/s3/server.go` (`dispatchBucket` / `dispatchObject`).
3. Add XML types to `internal/s3/xml.go`, handler in the matching file.
4. If storage is involved, extend `storage.SetBackend` and implement it in
   `internal/storage/disk`, keeping `ClusterLayer` the only cross-set code.
5. Add an integration test in `internal/s3/integration_test.go` that uses
   the AWS SDK (and minio-go when MinIO clients behave differently).

## Generated docs

`docs/reference/cli.md` and `docs/reference/errors.md` are generated from the
command table and the error definitions; regenerate them with `python scripts/gen-docs.py .` when you add a
command or an error code.

## Errors

Return `*s3err.Error` values (or storage sentinel errors mapped in
`s3/server.go:mapError`). Give every new error an actionable English `Hint`;
it is sent as `<Hint>` in the XML body and the `X-Pinion-Hint` header.
