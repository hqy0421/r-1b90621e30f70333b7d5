//! End-to-end contract tests for the per-sample decision ledger.
//!
//! These tests exercise the real capture pipeline (`lab::run_scenario`),
//! the authoritative replay (`replay_capture`), the derived-view path
//! (`recompute_view` + `write_view_capture`) and the shipped CLI binary.
//! They pin the guarantees from the decision-ledger task:
//!
//! * every sample has an accept/reject decision carrying window identity,
//!   median, MAD, effective threshold and source-selection generation;
//! * statistical outliers, negative-delay gates and stale-generation gates
//!   are three distinct classes;
//! * a decision is ordered before the estimate revision it references and
//!   reopening reproduces every recorded decision exactly;
//! * an upgraded strategy only produces a separate view artifact and never
//!   rewrites the parent capture;
//! * V1/V2 captures remain replayable in legacy/ledger mode.

use phasecompass::correlate::TimestampSample;
use phasecompass::elect::{ElectionDecision, ElectionReason};
use phasecompass::lab::{run_scenario, write_v1_sample};
use phasecompass::replay::{
    file_crc32, recompute_view, replay_capture, write_view_capture, ClassCounts, DecisionRow, ReplayReport,
};
use phasecompass::servo::{DecisionClass, Servo, ServoConfig, StrategyInfo, POLICY_MEDIAN_MAD_V1, POLICY_ROBUST_MAD_V2};
use phasecompass::trace::{migrate_v1_to_v2, TraceEvent, TraceReader, TraceVersion, TraceWriter};
use phasecompass::types::{ClockDomain, ExchangeKey, SampleDisposition, SourceId};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_path(label: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    std::env::temp_dir().join(format!(
        "pc-decision-ledger-{label}-{}-{n}-{nanos}.pccap",
        std::process::id()
    ))
}

fn remove(path: &Path) {
    let _ = std::fs::remove_file(path);
}

fn row_by_seq<'a>(report: &'a ReplayReport, sequence: u16) -> &'a DecisionRow {
    report
        .decisions
        .iter()
        .find(|row| row.evidence.sequence == sequence)
        .unwrap_or_else(|| panic!("no decision row for sequence {sequence}"))
}

fn assert_replay_ok(report: &ReplayReport) {
    assert!(
        report.is_ok(),
        "replay not ok:\nviolations={:#?}\nclock_mismatches={:#?}\nstrategy_check={:#?}",
        report.violations, report.clock_mismatches, report.strategy_check
    );
}

#[test]
fn decision_catalog_ledger_records_all_four_classes_and_reproduces() {
    let path = temp_path("catalog");
    let scenario = run_scenario("decision-catalog", Some(&path)).unwrap();
    assert_eq!(scenario.samples.len(), 11);
    assert_eq!(scenario.servo_decisions.len(), 11);
    assert_eq!(scenario.clock_reads.len(), 8);

    let report = replay_capture(&path).unwrap();
    assert_replay_ok(&report);

    let counts: ClassCounts = report.class_counts();
    assert_eq!(
        counts,
        ClassCounts { accepted: 8, statistical_outlier: 1, negative_delay: 1, stale_generation: 1 }
    );
    assert_eq!(report.elections.len(), 2);
    assert_eq!(report.decisions.len(), 11);
    assert_eq!(report.legacy_decisions.len(), 11);
    assert_eq!(report.estimates.len(), 8);
    assert_eq!(report.clock_checked, 8);
    assert!(report.clock_mismatches.is_empty());

    // The strategy manifest drives an exact re-execution of the original policy.
    let strategy = report.strategy.as_ref().expect("V3 capture carries a strategy manifest");
    assert_eq!(strategy.policy_code, POLICY_MEDIAN_MAD_V1);
    assert_eq!(strategy.generation, 1);
    assert_eq!(strategy.delay_outlier_floor_ns, 50_000);
    assert_eq!(strategy.delay_mad_multiplier, 6);
    let check = report.strategy_check.as_ref().expect("strategy check runs");
    assert_eq!(check.ingested, 11);
    assert_eq!(check.matched, 11);
    assert!(check.mismatches.is_empty());
    assert!(check.exact());

    // Every decision that names a revision is persisted before that revision.
    for row in &report.decisions {
        if let Some(estimate_offset) = row.estimate_offset {
            assert!(
                row.record_offset < estimate_offset,
                "decision #{} at {} must precede its estimate record at {estimate_offset}",
                row.evidence.decision_id, row.record_offset
            );
        }
        assert!(row.sample_offset.is_some(), "decision #{} must join a Sample record", row.evidence.decision_id);
    }

    // (1) Statistical anomaly: the seq7 path-delay spike.
    let spike = row_by_seq(&report, 7);
    let e = &spike.evidence;
    assert_eq!(e.class, DecisionClass::StatisticalOutlier);
    assert_eq!(e.disposition, SampleDisposition::DelayOutlier);
    assert!(e.outlier_test_applied);
    assert_eq!(e.source, SourceId::from_u64(0x1001));
    assert_eq!(e.domain, 7);
    assert_eq!(e.election_epoch, 1);
    assert_eq!(e.completed_at_ns, 7_002_600_000);
    assert_eq!(e.delay_ns, 1_310_001);
    assert_eq!(e.median_delay_ns, 100_000);
    assert_eq!(e.mad_delay_ns, 0);
    assert_eq!(e.threshold_floor_ns, 50_000);
    assert_eq!(e.threshold_mad_multiplier, 6);
    assert_eq!(e.threshold_ns, 50_000);
    assert_eq!(e.deviation_ns, 1_210_001);
    assert_eq!(e.referenced_revision, None);
    assert_eq!(e.policy_code, POLICY_MEDIAN_MAD_V1);
    assert_eq!(e.policy_generation, 1);
    assert_eq!(e.window.window_id, 1);
    assert_eq!(e.window.source, SourceId::from_u64(0x1001));
    assert_eq!(e.window.election_epoch, 1);
    assert_eq!(e.window.capacity_samples, 32);
    assert_eq!(e.window.members_before, 6);
    assert_eq!(e.window.members_after, 6);
    assert!(spike.estimate_offset.is_none());

    // (2) Negative delay is an input gate, not a statistical outlier.
    let negative = row_by_seq(&report, 8);
    let e = &negative.evidence;
    assert_eq!(e.class, DecisionClass::NegativeDelay);
    assert_eq!(e.disposition, SampleDisposition::NegativeDelay);
    assert!(!e.outlier_test_applied, "sign gate fires before the MAD test");
    assert_eq!(e.delay_ns, -60_000);
    assert_eq!(e.median_delay_ns, 100_000, "context window stats are still recorded");
    assert_eq!(e.mad_delay_ns, 0);
    assert_eq!(e.threshold_ns, 50_000);
    assert_eq!(e.referenced_revision, None);
    assert_eq!(e.window.window_id, 1);

    // (3) Stale-generation rejection after the epoch-2 failover. The evidence
    // keeps the SAMPLE's old generation while naming the ACTIVE window W2.
    let stale = row_by_seq(&report, 99);
    let e = &stale.evidence;
    assert_eq!(e.class, DecisionClass::StaleGeneration);
    assert_eq!(e.disposition, SampleDisposition::StaleEpoch);
    assert!(!e.outlier_test_applied, "generation gate fires before the MAD test");
    assert_eq!(e.source, SourceId::from_u64(0x1001));
    assert_eq!(e.election_epoch, 1);
    assert_eq!(e.sequence, 99);
    assert_eq!(e.window.window_id, 2);
    assert_eq!(e.window.source, SourceId::from_u64(0x2002));
    assert_eq!(e.window.election_epoch, 2);
    assert_eq!(e.window.members_before, 0);
    assert_eq!(e.window.members_after, 0);
    assert_eq!(e.referenced_revision, None);

    // (4) The new generation builds its own window and revisions continue.
    let first = row_by_seq(&report, 1);
    assert_eq!(first.evidence.class, DecisionClass::Accepted);
    assert_eq!(first.evidence.referenced_revision, Some(1));
    assert_eq!(first.evidence.window.window_id, 1);
    assert_eq!(first.evidence.window.members_before, 0, "first sample joins an empty window");
    assert_eq!(first.evidence.window.members_after, 1);
    assert!(first.record_offset < first.estimate_offset.unwrap());

    let second = row_by_seq(&report, 2);
    assert_eq!(second.evidence.window.members_before, 1);
    assert_eq!(second.evidence.window.members_after, 2);

    let backup_20 = row_by_seq(&report, 20);
    assert_eq!(backup_20.evidence.class, DecisionClass::Accepted);
    assert_eq!(backup_20.evidence.window.window_id, 2);
    assert_eq!(backup_20.evidence.window.source, SourceId::from_u64(0x2002));
    assert_eq!(backup_20.evidence.window.members_before, 0, "W2 starts empty after failover");
    assert_eq!(backup_20.evidence.window.members_after, 1);
    assert_eq!(backup_20.evidence.referenced_revision, Some(7));
    assert!(backup_20.record_offset < backup_20.estimate_offset.unwrap());

    let backup_21 = row_by_seq(&report, 21);
    assert_eq!(backup_21.evidence.window.members_before, 1);
    assert_eq!(backup_21.evidence.window.members_after, 2);
    assert_eq!(backup_21.evidence.referenced_revision, Some(8));
    assert!(backup_21.record_offset < backup_21.estimate_offset.unwrap());

    remove(&path);
}

#[test]
fn delay_step_spike_is_ledgered_but_never_reaches_a_revision() {
    let path = temp_path("delay-step");
    run_scenario("delay-step", Some(&path)).unwrap();
    let report = replay_capture(&path).unwrap();
    assert_replay_ok(&report);

    let counts = report.class_counts();
    assert_eq!(counts.accepted, 11);
    assert_eq!(counts.statistical_outlier, 1);

    let spike = row_by_seq(&report, 7);
    assert_eq!(spike.evidence.class, DecisionClass::StatisticalOutlier);
    assert_eq!(spike.evidence.threshold_ns, 50_000);
    assert_eq!(spike.evidence.referenced_revision, None);
    assert!(spike.estimate_offset.is_none());

    // Accepted decisions reference exactly the stored revisions 1..=11.
    let mut referenced: Vec<u64> =
        report.decisions.iter().filter_map(|row| row.evidence.referenced_revision).collect();
    referenced.sort_unstable();
    assert_eq!(referenced, (1u64..=11).collect::<Vec<_>>());
    let mut stored: Vec<u64> = report.estimates.keys().copied().collect();
    stored.sort_unstable();
    assert_eq!(stored, (1u64..=11).collect::<Vec<_>>());

    // Every clock read was reproduced from the replayed estimate publishes.
    assert_eq!(report.clock_checked, 11);
    assert!(report.clock_mismatches.is_empty());
    let check = report.strategy_check.as_ref().unwrap();
    assert_eq!((check.ingested, check.matched), (12, 12));

    remove(&path);
}

#[test]
fn derived_view_is_a_separate_artifact_and_parent_bytes_never_change() {
    let parent = temp_path("view-parent");
    run_scenario("decision-catalog", Some(&parent)).unwrap();
    let before_bytes = std::fs::read(&parent).unwrap();
    let parent_crc = file_crc32(&parent).unwrap();

    let view = recompute_view(&parent, StrategyInfo::robust_mad_v2()).unwrap();
    assert_eq!(view.entries.len(), 11);
    // The v2 policy (floor 25_000, k=4) still classifies the same three
    // non-accepted samples; thresholds differ and are recorded per view row.
    assert_eq!(view.disposition_changes, 0);
    assert!(view.entries.iter().all(|entry| entry.view.policy_code == POLICY_ROBUST_MAD_V2));
    let spike = view.entries.iter().find(|entry| entry.sample.key.sequence == 7).unwrap();
    assert_eq!(spike.view.class, DecisionClass::StatisticalOutlier);
    assert_eq!(spike.view.threshold_ns, 25_000);
    // The view keeps the original historical evidence side by side.
    let original = spike.original.as_ref().expect("parent decision joined");
    assert_eq!(original.policy_code, POLICY_MEDIAN_MAD_V1);
    assert_eq!(original.threshold_ns, 50_000);

    let view_path = temp_path("view-out");
    write_view_capture(&view_path, &view).unwrap();

    // The parent file is byte-for-byte untouched by view computation/writing.
    assert_eq!(std::fs::read(&parent).unwrap(), before_bytes);
    assert_eq!(file_crc32(&parent).unwrap(), parent_crc);

    // The parent still replays under its original v1 strategy and thresholds.
    let parent_report = replay_capture(&parent).unwrap();
    assert_replay_ok(&parent_report);
    let parent_spike = row_by_seq(&parent_report, 7);
    assert_eq!(parent_spike.evidence.policy_code, POLICY_MEDIAN_MAD_V1);
    assert_eq!(parent_spike.evidence.threshold_ns, 50_000);

    // The view file is self-contained: manifest binding, interleaved elections,
    // its own decisions and exact strategy re-execution.
    let view_report = replay_capture(&view_path).unwrap();
    assert_replay_ok(&view_report);
    let manifest = view_report.view_manifest.as_ref().expect("view carries a ViewManifest");
    assert_eq!(manifest.parent_crc32, parent_crc);
    assert_eq!(manifest.parent_path, parent.display().to_string());
    assert_eq!(manifest.strategy.policy_code, POLICY_ROBUST_MAD_V2);
    assert_eq!(view_report.elections.len(), 2, "elections stay interleaved in the view timeline");
    let check = view_report.strategy_check.as_ref().unwrap();
    assert!(check.exact(), "view strategy must reproduce 11/11: {:?}", check.mismatches);
    let view_spike = row_by_seq(&view_report, 7);
    assert_eq!(view_spike.evidence.policy_code, POLICY_ROBUST_MAD_V2);
    assert_eq!(view_spike.evidence.threshold_ns, 25_000);

    remove(&parent);
    remove(&view_path);
}

#[test]
fn upgraded_permissive_view_can_change_disposition_but_history_keeps_original() {
    let parent = temp_path("change-parent");
    run_scenario("decision-catalog", Some(&parent)).unwrap();
    let before = std::fs::read(&parent).unwrap();

    // A deliberately permissive upgraded policy accepts the big spike.
    let mut permissive = StrategyInfo::robust_mad_v2();
    permissive.delay_outlier_floor_ns = 2_000_000;
    permissive.delay_mad_multiplier = 1;
    let view = recompute_view(&parent, permissive).unwrap();
    assert!(view.disposition_changes >= 1, "expected at least the spike to flip");
    let spike_entry = view.entries.iter().find(|e| e.sample.key.sequence == 7).unwrap();
    assert!(spike_entry.disposition_changed);
    assert_eq!(spike_entry.view.disposition, SampleDisposition::Accepted);
    assert_eq!(spike_entry.view.class, DecisionClass::Accepted);
    assert_eq!(spike_entry.view.threshold_ns, 2_000_000);
    assert!(spike_entry.view.referenced_revision.is_some());

    let view_path = temp_path("change-view");
    write_view_capture(&view_path, &view).unwrap();
    let view_report = replay_capture(&view_path).unwrap();
    assert_replay_ok(&view_report);

    // History is not rewritten: the parent still records the spike rejection.
    assert_eq!(std::fs::read(&parent).unwrap(), before);
    let parent_report = replay_capture(&parent).unwrap();
    assert_eq!(row_by_seq(&parent_report, 7).evidence.disposition, SampleDisposition::DelayOutlier);

    remove(&parent);
    remove(&view_path);
}

#[test]
fn v1_and_migrated_v2_captures_replay_in_legacy_mode() {
    let v1 = temp_path("legacy-v1");
    let v2 = temp_path("legacy-v2");
    write_v1_sample(&v1).unwrap();
    migrate_v1_to_v2(&v1, &v2, SourceId::from_u64(0x0102_0304_0506_0708), 1).unwrap();

    let v1_report = replay_capture(&v1).unwrap();
    assert_eq!(v1_report.version, TraceVersion::V1);
    assert_eq!(v1_report.decisions.len(), 0);
    assert!(v1_report.strategy_check.is_none());
    assert_replay_ok(&v1_report);

    let v2_report = replay_capture(&v2).unwrap();
    assert_eq!(v2_report.version, TraceVersion::V2);
    assert_eq!(v2_report.samples.len(), 8);
    assert_eq!(v2_report.decisions.len(), 0);
    assert!(v2_report.strategy_check.is_none());
    assert_replay_ok(&v2_report);

    remove(&v1);
    remove(&v2);
}

#[test]
fn decision_record_is_durable_and_visible_before_writer_finishes() {
    let path = temp_path("durability");
    let mut writer = TraceWriter::create(&path, TraceVersion::V3).unwrap();
    writer
        .append_durable(&TraceEvent::Strategy(StrategyInfo::median_mad_v1()))
        .unwrap();
    let election = ElectionDecision {
        epoch: 1,
        previous: None,
        selected: Some(SourceId::from_u64(0x1001)),
        reason: ElectionReason::Initial,
        at_ns: 0,
    };
    writer.append(&TraceEvent::Election(election)).unwrap();

    let mut servo = Servo::new_with_strategy(ServoConfig::default(), StrategyInfo::median_mad_v1());
    servo.select_source(Some(SourceId::from_u64(0x1001)), 1, 0);
    let sample = TimestampSample {
        key: ExchangeKey { source: SourceId::from_u64(0x1001), domain: 7, sequence: 1, epoch: 1 },
        timestamp_domain: ClockDomain::Simulated,
        t1_master_send: 0,
        t2_local_receive: 0,
        t3_local_send: 0,
        t4_master_receive: 0,
        sync_correction_ns: 0,
        delay_correction_ns: 0,
        offset_ns: 10,
        mean_path_delay_ns: 100_000,
        completed_at_ns: 1_000_180_000,
    };
    writer.append(&TraceEvent::Sample(sample)).unwrap();
    let decision = servo.ingest(sample);

    // append_durable flushes AND syncs the decision before returning; the
    // writer is deliberately still open and no final flush has happened.
    let decision_offset = writer
        .append_durable(&TraceEvent::Decision { evidence: decision.evidence, estimate: decision.estimate })
        .unwrap();
    assert!(decision_offset >= 16, "decision record starts after the 16-byte header");

    // A second handle opens the capture and reads the synced decision back.
    let reader = TraceReader::open(&path).unwrap();
    let records = reader.read_all().unwrap();
    assert!(
        records.iter().any(|record| matches!(&record.event, TraceEvent::Decision { .. })),
        "durable decision must be readable while the writer is still alive"
    );

    // The referenced estimate is only appended afterwards; once flushed the
    // full chain replays with the ordering invariant satisfied.
    if let Some(estimate) = decision.estimate {
        writer.append(&TraceEvent::Estimate(estimate)).unwrap();
        writer.flush_durable().unwrap();
    }
    let report = replay_capture(&path).unwrap();
    assert_replay_ok(&report);
    assert_eq!(report.decisions.len(), 1);
    assert_eq!(report.strategy_check.as_ref().unwrap().matched, 1);

    drop(writer);
    remove(&path);
}

#[test]
fn replay_detects_a_decision_recorded_after_its_estimate() {
    // Build a real decision/estimate pair with the stock policy.
    let sample = TimestampSample {
        key: ExchangeKey { source: SourceId::from_u64(0x1001), domain: 7, sequence: 1, epoch: 1 },
        timestamp_domain: ClockDomain::Simulated,
        t1_master_send: 0,
        t2_local_receive: 0,
        t3_local_send: 0,
        t4_master_receive: 0,
        sync_correction_ns: 0,
        delay_correction_ns: 0,
        offset_ns: 10,
        mean_path_delay_ns: 100_000,
        completed_at_ns: 1_000_180_000,
    };
    let mut servo = Servo::new_with_strategy(ServoConfig::default(), StrategyInfo::median_mad_v1());
    servo.select_source(Some(SourceId::from_u64(0x1001)), 1, 0);
    let decision = servo.ingest(sample);
    let estimate = decision.estimate.expect("first clean sample produces a revision");
    assert_eq!(decision.evidence.referenced_revision, Some(estimate.revision));

    // Deliberately write the Estimate revision BEFORE the Decision that
    // references it — the inverse of the required durable ordering.
    let path = temp_path("order-violation");
    let mut writer = TraceWriter::create(&path, TraceVersion::V3).unwrap();
    writer.append_durable(&TraceEvent::Estimate(estimate)).unwrap();
    writer.append(&TraceEvent::Sample(sample)).unwrap();
    writer
        .append_durable(&TraceEvent::Decision { evidence: decision.evidence, estimate: decision.estimate })
        .unwrap();
    writer.flush_durable().unwrap();
    drop(writer);

    let report = replay_capture(&path).unwrap();
    assert!(!report.is_ok(), "reordered journal must fail the verdict");
    assert!(
        report
            .violations
            .iter()
            .any(|v| v.contains("persistence order violation") && v.contains("decision #1")),
        "expected an ordering violation, got: {:#?}",
        report.violations
    );
    remove(&path);
}

#[test]
fn shipped_cli_drives_catalog_replay_and_view() {
    // Cargo exposes the built binary path at compile time to integration tests.
    let exe = env!("CARGO_BIN_EXE_phasecompass-lab");
    let catalog = temp_path("cli-catalog");
    let view_path = temp_path("cli-view");

    let scenario = std::process::Command::new(&exe)
        .args(["decision-catalog", "--trace", catalog.to_str().unwrap()])
        .output()
        .expect("run lab CLI");
    assert!(
        scenario.status.success(),
        "scenario CLI failed: {}",
        String::from_utf8_lossy(&scenario.stderr)
    );
    let scenario_stdout = String::from_utf8_lossy(&scenario.stdout);
    assert!(scenario_stdout.contains("scenario=decision-catalog"));
    assert!(scenario_stdout.contains("decisions=11"));

    let replay = std::process::Command::new(&exe)
        .args(["replay", catalog.to_str().unwrap()])
        .output()
        .expect("run replay CLI");
    assert!(replay.status.success(), "replay CLI failed: {}", String::from_utf8_lossy(&replay.stderr));
    let replay_text = String::from_utf8_lossy(&replay.stdout);
    assert!(replay_text.contains("REPLAY OK"));
    assert!(replay_text.contains("11/11 decisions reproduced exactly"));
    assert!(replay_text.contains("statistical_outlier=1 negative_delay=1 stale_generation=1"));
    assert!(replay_text.contains("REJECTED as statistical_outlier"));
    assert!(replay_text.contains("REJECTED as negative_delay"));
    assert!(replay_text.contains("REJECTED as stale_generation"));
    assert!(replay_text.contains("persisted-before-estimate"));

    let view = std::process::Command::new(&exe)
        .args(["view", catalog.to_str().unwrap(), "--policy", "v2", "--out", view_path.to_str().unwrap()])
        .output()
        .expect("run view CLI");
    assert!(view.status.success(), "view CLI failed: {}", String::from_utf8_lossy(&view.stderr));
    assert!(String::from_utf8_lossy(&view.stdout).contains("robust-mad-window/v2"));

    let view_replay = std::process::Command::new(&exe)
        .args(["replay", view_path.to_str().unwrap()])
        .output()
        .expect("run view replay CLI");
    assert!(
        view_replay.status.success(),
        "view replay CLI failed: {}",
        String::from_utf8_lossy(&view_replay.stderr)
    );
    let view_text = String::from_utf8_lossy(&view_replay.stdout);
    assert!(view_text.contains("DERIVED VIEW"));
    assert!(view_text.contains("11/11 decisions reproduced exactly"));
    assert!(view_text.contains("REPLAY OK"));

    remove(&catalog);
    remove(&view_path);
}
