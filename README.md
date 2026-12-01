# PhaseCompass

PhaseCompass is a PTP-style clock discipline laboratory for a closed loopback network. It pairs two-way packet timestamps, elects a primary time source, estimates offset, path delay and frequency error, then exposes a monotonic corrected clock with an explicit error bound. Binary captures retain enough identity and decision evidence to reproduce source changes and estimator results.

The product has six production responsibilities under `src/`: `wire`, `elect`, `correlate`, `servo`, `clock` and `trace`. `lab` connects them for deterministic scenarios. The UDP binary uses the same wire codec on a real non-privileged loopback socket.

## Build and test

```bash
cargo test --all-targets
cargo build --release --locked
```

The author verification runs these commands in the pinned remote Linux Docker environment. The repository has no third-party Rust dependencies. `tests/decision_ledger.rs` drives the catalog scenario, the replay ledger, derived views and the CLI end to end and pins the ordering, classification and history-immutability guarantees.

## Deterministic scenarios

```bash
cargo run --bin phasecompass-lab -- baseline --trace /tmp/baseline.pccap
cargo run --bin phasecompass-lab -- delay-step --trace /tmp/delay-step.pccap
cargo run --bin phasecompass-lab -- source-failover --trace /tmp/failover.pccap
cargo run --bin phasecompass-lab -- sequence-wrap
cargo run --bin phasecompass-lab -- decision-catalog --trace /tmp/catalog.pccap
cargo run --bin phasecompass-lab -- inspect /tmp/failover.pccap
cargo run --bin phasecompass-lab -- replay /tmp/failover.pccap
```

`delay-step` injects a single path-delay spike and keeps the raw sample while the servo rejects it. `source-failover` lets the primary expire, advances the election epoch and reacquires using a backup with a different phase and rate. `sequence-wrap` covers overlapping 16-bit sequence values without using the sequence alone as identity. `decision-catalog` exercises every decision class in one capture (see below).

## Per-sample decision ledger and replay

Every scenario written with `--trace` is a V3 append-only capture. Besides the raw `Sample`, `Election`, compact `Servo`, `Estimate` and `Clock` records, it stores:

* a `Strategy` manifest as the first record — policy code/name/generation plus the exact window capacity, minimum lock samples, MAD floor and multiplier, step threshold, frequency clamp and holdover parameters;
* one authoritative `Decision` record per sample. The decision is flushed and `sync_data`'d **before** the `Estimate` revision it references is appended;
* the full evidence of each decision: the sample key (`source`, `domain`, `sequence`, election epoch), completion time, computed delay, disposition and a coarse class — `accepted`, `statistical_outlier` (the candidate fails `|delay - median| > max(floor, k·MAD)`), `negative_delay` (physically impossible negative path delay rejected by the input sign gate before statistics), or `stale_generation` (the sample's `(source, epoch)` does not match the active election window);
* the `WindowIdentity` at decision time (window id, window source/epoch, capacity, members before/after, first/last sample time), plus median, MAD, effective threshold, floor, multiplier, deviation, whether the outlier test was applied, the referenced estimate revision and the policy lineage.

Gate rejections record the window's context median/MAD/threshold for explanation but set `outlier_test_applied = false`, so negative-delay and old-generation rejections are never mistaken for statistical anomalies.

`replay` reopens the capture and rebuilds the authoritative timeline from the recorded decisions rather than re-deciding with whatever strategy the current binary happens to contain: it joins each decision to its `Sample` by `(source, domain, sequence, epoch)`, verifies the decision-before-estimate offset order and agreement of embedded versus stored estimate, binds and reproduces every clock read by replaying estimate publishes through `DisciplinedClock`, and — when a strategy manifest is present — drives a fresh `Servo` with the manifest's exact configuration over the election/sample stream and compares the complete evidence of every decision. The output lists, per sample, the window identity, median/MAD/threshold, the class rationale and the persistence offsets; it ends with `REPLAY OK` or `REPLAY FAILED` and the process exits `1` on any violation, clock divergence or strategy mismatch. `replay --dump` keeps the raw `TraceReader` debug listing.

```bash
cargo run --bin phasecompass-lab -- replay /tmp/catalog.pccap
```

In `decision-catalog`, six clean primary samples (delay 100 000 ns, median 100 000, MAD 0, threshold 50 000 ns) open window W1/epoch 1. Seq 7 carries a 2.5 ms forward-delay spike: deviation 1 210 001 ns exceeds `max(50 000, 6·0)`, so it is recorded as `statistical_outlier`, stays in the capture as a raw sample, never enters the window and references no revision. Seq 8 has delay −60 000 ns and is rejected as `negative_delay` by the sign gate first. At t = 10 s the primary times out; election epoch 2 selects the backup `00000000:00002002` and opens W2. An injected seq-99 sample still tagged with the retired primary `00000000:00001001`/gen 1 is rejected as `stale_generation` while the active window is W2/gen 2. Backup seq 20 and 21 are accepted as revisions 7 and 8. The capture contains 52 records and replays 11/11 decisions and 8/8 clock reads exactly.

## Derived strategy views (history is immutable)

A strategy upgrade computes a separate view; it never rewrites a historical capture. `view` opens the parent read-only, recomputes every decision with another `StrategyInfo`, and — with `--out` — writes a **new** V3 file carrying a `ViewManifest` that binds the parent path, record count and CRC-32, the view policy lineage and a deterministic view id.

```bash
cargo run --bin phasecompass-lab -- view /tmp/catalog.pccap --policy v2
cargo run --bin phasecompass-lab -- view /tmp/catalog.pccap --policy v2 --out /tmp/catalog-view-v2.pccap
cargo run --bin phasecompass-lab -- replay /tmp/catalog-view-v2.pccap
cargo run --bin phasecompass-lab -- view /tmp/catalog.pccap --policy v1 \
    --floor-ns 2000000 --mad-multiplier 1 --out /tmp/catalog-permissive.pccap
```

Policy aliases: `v1` / `median-mad` / `original` is the frozen `median-mad-window` (floor 50 000 ns, MAD multiplier 6, lock after 6 samples); `v2` / `robust-mad` / `upgraded` is `robust-mad-window` (floor 25 000 ns, multiplier 4, lock after 4). `--floor-ns` and `--mad-multiplier` override the manifest values for experiments. The comparison rendering places the original recorded disposition/threshold next to the recomputed view decision and marks disposition changes (a permissive 2 000 000 ns floor, for instance, accepts the seq-7 spike). The view file is itself a complete replayable capture: elections stay interleaved with samples in parent order, each view decision is durable before its estimate record, and `replay` reproduces the view's own strategy 11/11. The parent file's bytes and its original decisions are unchanged — the integration suite asserts byte equality and a successful parent replay after every view operation.

## v1 stock capture and migration

The v1 format stores fixed-source timestamp samples. It intentionally has no election, decision or clock-evidence records. Generate a native v1 stock file and migrate it without changing the four raw timestamps:

```bash
cargo run --bin phasecompass-lab -- make-v1 fixtures/v1-primary.pccap
cargo run --bin phasecompass-lab -- migrate-v1 fixtures/v1-primary.pccap /tmp/v2.pccap 0102030405060708 1
cargo run --bin phasecompass-lab -- replay /tmp/v2.pccap
```

The migration assigns the supplied source and election epoch. It does not infer those values from packet arrival order.

## Real loopback UDP

In one process, bind a non-privileged master port:

```bash
cargo run --bin phasecompass-udp -- master 127.0.0.1:43190
```

Then send a probe from another process:

```bash
cargo run --bin phasecompass-udp -- probe 127.0.0.1:43190
```

The exchange prints decoded request and response frames. It does not set the host clock, open a raw socket or contact an external service.

## Trace recovery and versions

Each capture has a versioned file header and length-delimited CRC-protected records. The reader understands V1 (timestamp samples only), V2 (adds the sample identity triple, elections and compact servo records) and V3 (adds the durable per-sample `Decision` ledger with full evidence, the `Strategy` manifest and the derived `ViewManifest`). `inspect` reports the last valid record boundary. The library recovery API truncates only a partial tail and never silently skips a checksum failure in a complete record. V1 stock files can be migrated to V2 with `migrate-v1`; V2/V3 captures replay directly, and V2 captures without decision records replay in legacy mode from the compact records (or from samples alone).

