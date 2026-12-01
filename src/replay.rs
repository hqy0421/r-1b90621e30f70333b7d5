//! Durable decision-ledger replay and derived strategy views.
//!
//! The capture is an append-only journal of raw samples, election decisions,
//! per-sample accept/reject evidence, estimate revisions and clock evidence.
//! [`replay_capture`] rebuilds the authoritative timeline from the decision
//! records, verifies the persistence ordering
//! (decision before the estimate revision it references), reproduces the clock
//! reads by replaying the published estimates, and — when the capture carries a
//! strategy manifest — re-executes the *original* strategy over the raw samples
//! to prove the recorded decisions reproduce after reopening.
//!
//! [`recompute_view`] instead runs a (possibly upgraded) strategy over a
//! read-only capture and returns a separate [`ViewReport`]; [`write_view_capture`]
//! persists that view in a new file marked with a [`ViewManifest`]. The parent
//! capture is never opened for writing and its historical decision records are
//! never rewritten.

use crate::clock::{ClockConfig, ClockEvidence, DisciplinedClock};
use crate::correlate::TimestampSample;
use crate::elect::ElectionDecision;
use crate::error::Result;
use crate::servo::{DecisionEvidence, Estimate, Servo, StrategyInfo};
use crate::trace::{TraceEvent, TraceRecord, TraceVersion, TraceReader, ViewManifest};
use crate::types::{ClockDomain, ExchangeKey, SampleDisposition, SourceId, Timestamp};
use crate::wire::crc32;
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

/// One authoritative per-sample decision row as rebuilt from the capture.
#[derive(Clone, Debug)]
pub struct DecisionRow {
    pub record_offset: u64,
    pub evidence: DecisionEvidence,
    pub estimate: Option<Estimate>,
    pub sample_offset: Option<u64>,
    pub estimate_offset: Option<u64>,
}

/// A compact legacy `Servo` (kind 3) record, retained for cross-checking V3
/// companion records and for reading V1/V2 captures.
#[derive(Clone, Debug)]
pub struct LegacyDecisionRow {
    pub record_offset: u64,
    pub sample_offset: Option<u64>,
    pub disposition: SampleDisposition,
    pub median_ns: i64,
    pub mad_ns: i64,
    pub revision: Option<u64>,
}

/// Result of re-executing the captured strategy over the raw samples.
#[derive(Clone, Debug)]
pub struct StrategyCheck {
    pub strategy: StrategyInfo,
    pub ingested: usize,
    pub matched: usize,
    pub mismatches: Vec<String>,
}

impl StrategyCheck {
    pub fn exact(&self) -> bool {
        self.ingested > 0 && self.mismatches.is_empty() && self.matched == self.ingested
    }
}

/// Full rebuilt replay report.
#[derive(Clone, Debug)]
pub struct ReplayReport {
    pub path: PathBuf,
    pub version: TraceVersion,
    pub record_count: usize,
    pub strategy: Option<StrategyInfo>,
    pub view_manifest: Option<ViewManifest>,
    pub elections: Vec<ElectionDecision>,
    pub samples: Vec<(u64, TimestampSample)>,
    pub decisions: Vec<DecisionRow>,
    pub legacy_decisions: Vec<LegacyDecisionRow>,
    pub estimates: BTreeMap<u64, Estimate>,
    pub estimate_offsets: BTreeMap<u64, u64>,
    pub clock_reads: Vec<(u64, ClockEvidence)>,
    pub violations: Vec<String>,
    pub clock_checked: usize,
    pub clock_mismatches: Vec<String>,
    pub strategy_check: Option<StrategyCheck>,
}

impl ReplayReport {
    /// Hard integrity verdict: ordering/chain violations, clock divergence or
    /// non-reproducing strategy decisions all make the replay fail.
    pub fn is_ok(&self) -> bool {
        self.violations.is_empty()
            && self.clock_mismatches.is_empty()
            && self.strategy_check.as_ref().map_or(true, StrategyCheck::exact)
    }

    pub fn class_counts(&self) -> ClassCounts {
        let mut counts = ClassCounts::default();
        for row in &self.decisions {
            match row.evidence.class {
                crate::servo::DecisionClass::Accepted => counts.accepted += 1,
                crate::servo::DecisionClass::StatisticalOutlier => counts.statistical_outlier += 1,
                crate::servo::DecisionClass::NegativeDelay => counts.negative_delay += 1,
                crate::servo::DecisionClass::StaleGeneration => counts.stale_generation += 1,
            }
        }
        counts
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ClassCounts {
    pub accepted: usize,
    pub statistical_outlier: usize,
    pub negative_delay: usize,
    pub stale_generation: usize,
}

/// Replay a capture file and rebuild the authoritative decision timeline.
pub fn replay_capture(path: impl AsRef<Path>) -> Result<ReplayReport> {
    let path = path.as_ref().to_path_buf();
    let reader = TraceReader::open(&path)?;
    let version = reader.version();
    let records = reader.read_all()?;
    Ok(build_report(path, version, records))
}

/// Replay from already-read records (used by tests and the view tooling).
pub fn replay_records(path: impl AsRef<Path>, records: Vec<TraceRecord>, version: TraceVersion) -> ReplayReport {
    build_report(path.as_ref().to_path_buf(), version, records)
}

fn evidence_key(evidence: &DecisionEvidence) -> ExchangeKey {
    ExchangeKey {
        source: evidence.source,
        domain: evidence.domain,
        sequence: evidence.sequence,
        epoch: evidence.election_epoch,
    }
}

fn build_report(path: PathBuf, version: TraceVersion, records: Vec<TraceRecord>) -> ReplayReport {
    let mut strategy: Option<StrategyInfo> = None;
    let mut view_manifest: Option<ViewManifest> = None;
    let mut elections = Vec::new();
    let mut samples: Vec<(u64, TimestampSample)> = Vec::new();
    let mut sample_offsets: HashMap<ExchangeKey, u64> = HashMap::new();
    let mut decisions: Vec<DecisionRow> = Vec::new();
    let mut legacy_decisions: Vec<LegacyDecisionRow> = Vec::new();
    let mut estimates: BTreeMap<u64, Estimate> = BTreeMap::new();
    let mut estimate_offsets: BTreeMap<u64, u64> = BTreeMap::new();
    let mut clock_reads: Vec<(u64, ClockEvidence)> = Vec::new();
    let mut last_sample_offset: Option<u64> = None;

    for record in &records {
        match &record.event {
            TraceEvent::Strategy(info) => {
                if strategy.is_none() { strategy = Some(info.clone()); }
            }
            TraceEvent::ViewManifest(manifest) => {
                if view_manifest.is_none() { view_manifest = Some(manifest.clone()); }
                if strategy.is_none() { strategy = Some(manifest.strategy.clone()); }
            }
            TraceEvent::Election(decision) => elections.push(*decision),
            TraceEvent::Sample(sample) => {
                sample_offsets.insert(sample.key, record.offset);
                samples.push((record.offset, sample.clone()));
                last_sample_offset = Some(record.offset);
            }
            TraceEvent::Decision { evidence, estimate } => {
                let sample_offset = sample_offsets.get(&evidence_key(evidence)).copied();
                decisions.push(DecisionRow {
                    record_offset: record.offset,
                    evidence: *evidence,
                    estimate: estimate.clone(),
                    sample_offset,
                    estimate_offset: None,
                });
            }
            TraceEvent::Servo { decision } => {
                legacy_decisions.push(LegacyDecisionRow {
                    record_offset: record.offset,
                    sample_offset: last_sample_offset,
                    disposition: decision.disposition,
                    median_ns: decision.delay_median_ns,
                    mad_ns: decision.delay_mad_ns,
                    revision: decision.estimate.map(|estimate| estimate.revision),
                });
            }
            TraceEvent::Estimate(estimate) => {
                estimates.insert(estimate.revision, *estimate);
                estimate_offsets.insert(estimate.revision, record.offset);
            }
            TraceEvent::Clock(evidence) => clock_reads.push((record.offset, *evidence)),
            TraceEvent::Marker { .. } => {}
        }
    }

    let mut violations = Vec::new();

    // Decision -> revision ordering and reference integrity.
    for row in &mut decisions {
        let revision = row.evidence.referenced_revision;
        row.estimate_offset = revision.and_then(|rev| estimate_offsets.get(&rev).copied());
        if let Some(rev) = revision {
            match row.estimate_offset {
                None => violations.push(format!(
                    "decision #{} at offset {} references estimate revision {rev}, but no Estimate record carries that revision",
                    row.evidence.decision_id, row.record_offset
                )),
                Some(est_offset) if row.record_offset > est_offset => violations.push(format!(
                    "persistence order violation: decision #{} at offset {} references revision {rev} whose Estimate record is at offset {est_offset} (revision was persisted before the decision)",
                    row.evidence.decision_id, row.record_offset
                )),
                Some(_) => {}
            }
            if let Some(embedded) = &row.estimate {
                if embedded.revision != rev {
                    violations.push(format!(
                        "decision #{} embeds estimate revision {} but names referenced_revision={rev}",
                        row.evidence.decision_id, embedded.revision
                    ));
                }
                if let Some(stored) = estimates.get(&rev) {
                    if stored != embedded {
                        violations.push(format!(
                            "decision #{} embedded estimate for revision {rev} does not match the Estimate record",
                            row.evidence.decision_id
                        ));
                    }
                }
            }
        } else if row.estimate.is_some() {
            violations.push(format!(
                "decision #{} at offset {} has no referenced revision but carries an embedded estimate",
                row.evidence.decision_id, row.record_offset
            ));
        }
        if row.sample_offset.is_none() {
            violations.push(format!(
                "decision #{} at offset {} has no matching Sample record for {} seq={} gen={}",
                row.evidence.decision_id, row.record_offset,
                row.evidence.source, row.evidence.sequence, row.evidence.election_epoch
            ));
        }
    }

    // Compact kind-3 companion records must agree with the rich V3 decisions.
    for legacy in &legacy_decisions {
        let matching = decisions.iter().find(|row| row.sample_offset == legacy.sample_offset
            && legacy.sample_offset.is_some());
        if let Some(rich) = matching {
            if rich.evidence.disposition != legacy.disposition
                || rich.evidence.median_delay_ns != legacy.median_ns
                || rich.evidence.mad_delay_ns != legacy.mad_ns
                || rich.evidence.referenced_revision != legacy.revision
            {
                violations.push(format!(
                    "compact Servo record at offset {} disagrees with Decision record at offset {}",
                    legacy.record_offset, rich.record_offset
                ));
            }
        }
    }

    // Clock evidence must bind to an existing estimate revision and generation.
    for (offset, clock) in &clock_reads {
        match estimates.get(&clock.estimate_revision) {
            None => violations.push(format!(
                "Clock record at offset {offset} references missing estimate revision {}",
                clock.estimate_revision
            )),
            Some(estimate) => {
                if estimate.source != clock.source || estimate.election_epoch != clock.election_epoch {
                    violations.push(format!(
                        "Clock record at offset {offset} binds revision {} to {} gen={}, but the estimate is {} gen={}",
                        clock.estimate_revision, clock.source, clock.election_epoch,
                        estimate.source, estimate.election_epoch
                    ));
                }
            }
        }
    }

    // Reproduce clock reads by replaying published estimates in record order.
    let domain = samples.first().map(|(_, sample)| sample.timestamp_domain)
        .or_else(|| clock_reads.first().map(|(_, clock)| clock.raw.domain))
        .unwrap_or(ClockDomain::Simulated);
    let mut clock = DisciplinedClock::new(domain, ClockConfig::default());
    let mut clock_checked = 0usize;
    let mut clock_mismatches = Vec::new();
    for record in &records {
        match &record.event {
            TraceEvent::Estimate(estimate) => {
                if let Err(error) = clock.publish(*estimate, Timestamp::new(domain, estimate.sample_time_ns)) {
                    clock_mismatches.push(format!("replay publish of revision {} failed: {error}", estimate.revision));
                }
            }
            TraceEvent::Clock(captured) => {
                match clock.read(captured.raw) {
                    Ok(reproduced) => {
                        clock_checked += 1;
                        if reproduced.corrected_ns != captured.corrected_ns
                            || reproduced.error_bound_ns != captured.error_bound_ns
                            || reproduced.state != captured.state
                            || reproduced.estimate_revision != captured.estimate_revision
                            || reproduced.source != captured.source
                            || reproduced.election_epoch != captured.election_epoch
                        {
                            clock_mismatches.push(format!(
                                "Clock read at offset {} revision {} not reproduced: captured corrected={} error={} state={:?}; replayed corrected={} error={} state={:?}",
                                record.offset, captured.estimate_revision,
                                captured.corrected_ns, captured.error_bound_ns, captured.state,
                                reproduced.corrected_ns, reproduced.error_bound_ns, reproduced.state
                            ));
                        }
                    }
                    Err(error) => clock_mismatches.push(format!("replay clock read at offset {} failed: {error}", record.offset)),
                }
            }
            _ => {}
        }
    }

    // Re-execute the exact captured strategy over the raw sample stream.
    let strategy_check = strategy.as_ref().map(|strategy| {
        let mut servo = Servo::new_with_strategy(strategy.config(), strategy.clone());
        let by_key: HashMap<ExchangeKey, &DecisionRow> = decisions
            .iter()
            .map(|row| (evidence_key(&row.evidence), row))
            .collect();
        let mut ingested = 0usize;
        let mut matched = 0usize;
        let mut mismatches = Vec::new();
        for record in &records {
            match &record.event {
                TraceEvent::Election(decision) => {
                    servo.select_source(decision.selected, decision.epoch, decision.at_ns);
                }
                TraceEvent::Sample(sample) => {
                    let Some(row) = by_key.get(&sample.key) else { continue; };
                    let reproduced = servo.ingest(sample.clone());
                    ingested += 1;
                    if reproduced.evidence == row.evidence {
                        matched += 1;
                    } else {
                        mismatches.push(format!(
                            "sample {} seq={} gen={} at offset {} reproduces {} but ledger records {}",
                            sample.key.source, sample.key.sequence, sample.key.epoch, record.offset,
                            format_evidence_brief(&reproduced.evidence),
                            format_evidence_brief(&row.evidence)
                        ));
                    }
                }
                _ => {}
            }
        }
        StrategyCheck { strategy: strategy.clone(), ingested, matched, mismatches }
    });

    ReplayReport {
        path,
        version,
        record_count: records.len(),
        strategy,
        view_manifest,
        elections,
        samples,
        decisions,
        legacy_decisions,
        estimates,
        estimate_offsets,
        clock_reads,
        violations,
        clock_checked,
        clock_mismatches,
        strategy_check,
    }
}

fn format_evidence_brief(evidence: &DecisionEvidence) -> String {
    format!(
        "id={} {} median={} mad={} thr={} rev={:?} window=W{}/{}",
        evidence.decision_id, evidence.disposition.name(), evidence.median_delay_ns,
        evidence.mad_delay_ns, evidence.threshold_ns, evidence.referenced_revision,
        evidence.window.window_id, evidence.class.name()
    )
}

/// CRC-32 of a capture file's bytes (used to bind a derived view to its parent).
pub fn file_crc32(path: impl AsRef<Path>) -> Result<u32> {
    Ok(crc32(&std::fs::read(path)?))
}

// ---------------------------------------------------------------------------
// Derived strategy views
// ---------------------------------------------------------------------------

/// One recomputed view decision alongside the original historical decision.
#[derive(Clone, Debug)]
pub struct ViewEntry {
    pub sample: TimestampSample,
    pub original: Option<DecisionEvidence>,
    pub view: DecisionEvidence,
    pub estimate: Option<Estimate>,
    pub disposition_changed: bool,
}

/// One step of the parent timeline that a derived view must reproduce in
/// order when it is persisted as its own capture. Elections must stay
/// interleaved with samples, otherwise reopening the view would drive the
/// re-execution servo through every election before any sample and misassign
/// windows and revision numbers.
#[derive(Clone, Debug)]
pub enum ViewTimelineStep {
    Election(ElectionDecision),
    /// Index into [`ViewReport::entries`].
    Entry(usize),
}

/// A separately computed strategy view. The parent capture is only read.
#[derive(Clone, Debug)]
pub struct ViewReport {
    pub parent_path: String,
    pub parent_records: usize,
    pub parent_crc32: u32,
    pub policy: StrategyInfo,
    pub elections: Vec<ElectionDecision>,
    pub entries: Vec<ViewEntry>,
    /// Parent-order skeleton (elections interleaved with sample entries) used
    /// by [`write_view_capture`] so the view file replays with identical
    /// window/generation transitions.
    pub timeline: Vec<ViewTimelineStep>,
    pub disposition_changes: usize,
}

impl ViewReport {
    pub fn class_counts(&self) -> ClassCounts {
        let mut counts = ClassCounts::default();
        for entry in &self.entries {
            match entry.view.class {
                crate::servo::DecisionClass::Accepted => counts.accepted += 1,
                crate::servo::DecisionClass::StatisticalOutlier => counts.statistical_outlier += 1,
                crate::servo::DecisionClass::NegativeDelay => counts.negative_delay += 1,
                crate::servo::DecisionClass::StaleGeneration => counts.stale_generation += 1,
            }
        }
        counts
    }

    /// Deterministic view id: parent checksum plus policy lineage.
    pub fn view_id(&self) -> u64 {
        let material = format!(
            "phasecompass-view|parent-crc={:08x}|policy={}|gen={}",
            self.parent_crc32, self.policy.policy_code, self.policy.generation
        );
        u64::from(crc32(material.as_bytes()))
    }
}

/// Recompute a strategy view from a capture file without modifying it.
pub fn recompute_view(path: impl AsRef<Path>, policy: StrategyInfo) -> Result<ViewReport> {
    let path = path.as_ref();
    let bytes = std::fs::read(path)?;
    let parent_crc32 = crc32(&bytes);
    let parent_path = path.display().to_string();
    let reader = TraceReader::open(path)?;
    let version = reader.version();
    let records = reader.read_all()?;
    Ok(recompute_view_records(&records, &parent_path, parent_crc32, policy, version))
}

/// Recompute a view from in-memory records.
pub fn recompute_view_records(
    records: &[TraceRecord],
    parent_path: &str,
    parent_crc32: u32,
    policy: StrategyInfo,
    _version: TraceVersion,
) -> ViewReport {
    let elections: Vec<ElectionDecision> = records
        .iter()
        .filter_map(|record| match &record.event {
            TraceEvent::Election(decision) => Some(*decision),
            _ => None,
        })
        .collect();

    let original_by_key: HashMap<ExchangeKey, DecisionEvidence> = records
        .iter()
        .filter_map(|record| match &record.event {
            TraceEvent::Decision { evidence, .. } => Some((evidence_key(evidence), *evidence)),
            _ => None,
        })
        .collect();

    let mut servo = Servo::new_with_strategy(policy.config(), policy.clone());
    let mut entries = Vec::new();
    let mut timeline = Vec::new();
    let mut disposition_changes = 0usize;

    for record in records {
        match &record.event {
            TraceEvent::Election(decision) => {
                servo.select_source(decision.selected, decision.epoch, decision.at_ns);
                timeline.push(ViewTimelineStep::Election(*decision));
            }
            TraceEvent::Sample(sample) => {
                // Captures without election records (e.g. migrated V2 files)
                // carry the assigned identity on the sample keys; bootstrap
                // the window from that identity so the view re-analyses the
                // data. Mirror the bootstrap as a timeline election step so
                // the persisted view replays through the same transition.
                if servo.active_source().is_none() && sample.key.source != SourceId::ZERO {
                    servo.select_source(Some(sample.key.source), sample.key.epoch, sample.completed_at_ns);
                    timeline.push(ViewTimelineStep::Election(ElectionDecision {
                        epoch: sample.key.epoch, previous: None,
                        selected: Some(sample.key.source),
                        reason: crate::elect::ElectionReason::Initial,
                        at_ns: sample.completed_at_ns,
                    }));
                }
                let decision = servo.ingest(sample.clone());
                let original = original_by_key.get(&sample.key).copied();
                let disposition_changed = original.is_some_and(|old| old.disposition != decision.evidence.disposition);
                if disposition_changed { disposition_changes += 1; }
                let entry_index = entries.len();
                entries.push(ViewEntry {
                    sample: sample.clone(),
                    original,
                    view: decision.evidence,
                    estimate: decision.estimate,
                    disposition_changed,
                });
                timeline.push(ViewTimelineStep::Entry(entry_index));
            }
            _ => {}
        }
    }

    ViewReport {
        parent_path: parent_path.to_string(),
        parent_records: records.len(),
        parent_crc32,
        policy,
        elections,
        entries,
        timeline,
        disposition_changes,
    }
}

/// Write a derived view to a NEW capture file. The parent is not touched.
///
/// The view file contains a [`ViewManifest`], the election/sample observations
/// copied from the parent (raw facts), and the view's own decision and
/// estimate records tagged with the upgraded policy lineage.
pub fn write_view_capture(path: impl AsRef<Path>, view: &ViewReport) -> Result<()> {
    let path = path.as_ref();
    let mut writer = crate::trace::TraceWriter::create(path, TraceVersion::V3)?;
    writer.append(&TraceEvent::ViewManifest(ViewManifest {
        view_id: view.view_id(),
        parent_path: view.parent_path.clone(),
        parent_records: view.parent_records as u64,
        parent_crc32: view.parent_crc32,
        strategy: view.policy.clone(),
        detail: format!(
            "derived strategy view; {} samples recomputed; {} disposition changes vs parent ledger",
            view.entries.len(), view.disposition_changes
        ),
    }))?;
    writer.flush_durable()?;
    // Walk the parent-ordered timeline so election/generation transitions stay
    // interleaved with the samples they govern.
    for step in &view.timeline {
        match step {
            ViewTimelineStep::Election(election) => {
                writer.append(&TraceEvent::Election(*election))?;
            }
            ViewTimelineStep::Entry(index) => {
                let entry = &view.entries[*index];
                writer.append(&TraceEvent::Sample(entry.sample.clone()))?;
                // The view decision is fsynced before its revision record is
                // ever appended, preserving the same ordering invariant as the
                // authoritative capture.
                writer.append_durable(&TraceEvent::Decision { evidence: entry.view, estimate: entry.estimate })?;
                if let Some(estimate) = entry.estimate {
                    writer.append(&TraceEvent::Estimate(estimate))?;
                }
            }
        }
    }
    writer.flush_durable()?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Human-readable rendering
// ---------------------------------------------------------------------------

pub fn render_replay(report: &ReplayReport) -> String {
    let mut out = String::new();
    out.push_str(&format!("phasecompass replay: {}\n", report.path.display()));
    out.push_str(&format!(
        "format={:?} records={} elections={} samples={} decision_records={} compact_servos={}\n",
        report.version, report.record_count, report.elections.len(), report.samples.len(),
        report.decisions.len(), report.legacy_decisions.len()
    ));
    if let Some(manifest) = &report.view_manifest {
        out.push_str(&format!(
            "DERIVED VIEW view_id={:016x} parent={} parent_crc32={:08x} policy={}\n",
            manifest.view_id, manifest.parent_path, manifest.parent_crc32, manifest.strategy.label()
        ));
    }
    if let Some(strategy) = &report.strategy {
        out.push_str(&format!(
            "strategy={} window={} min_lock={} floor_ns={} mad_k={}\n",
            strategy.label(), strategy.window, strategy.minimum_lock_samples,
            strategy.delay_outlier_floor_ns, strategy.delay_mad_multiplier
        ));
    } else {
        out.push_str("strategy=none (legacy capture without strategy manifest; ledger rebuilt from recorded decisions)\n");
    }
    let counts = report.class_counts();
    out.push_str(&format!(
        "decisions: accepted={} statistical_outlier={} negative_delay={} stale_generation={}\n",
        counts.accepted, counts.statistical_outlier, counts.negative_delay, counts.stale_generation
    ));
    out.push_str("decision ledger (authoritative capture order):\n");
    for row in &report.decisions {
        out.push_str(&render_decision_row(row));
    }
    if report.decisions.is_empty() && !report.legacy_decisions.is_empty() {
        out.push_str("  (only compact v1/v2 Servo records present; no window/threshold evidence)\n");
        for legacy in &report.legacy_decisions {
            out.push_str(&format!(
                "  off={} disposition={:?} median_ns={} mad_ns={} revision={:?}\n",
                legacy.record_offset, legacy.disposition, legacy.median_ns, legacy.mad_ns, legacy.revision
            ));
        }
    }

    out.push_str(&format!(
        "chain: {} estimate revisions indexed; clock reads reproduced {}/{} exactly\n",
        report.estimates.len(), report.clock_checked - report.clock_mismatches.len(), report.clock_checked
    ));
    for violation in &report.violations {
        out.push_str(&format!("VIOLATION: {violation}\n"));
    }
    for mismatch in &report.clock_mismatches {
        out.push_str(&format!("CLOCK MISMATCH: {mismatch}\n"));
    }
    if let Some(check) = &report.strategy_check {
        if check.mismatches.is_empty() {
            out.push_str(&format!(
                "strategy re-execution [{}]: {}/{} decisions reproduced exactly\n",
                check.strategy.label(), check.matched, check.ingested
            ));
        } else {
            out.push_str(&format!(
                "strategy re-execution [{}]: {}/{} matched, {} mismatches\n",
                check.strategy.label(), check.matched, check.ingested, check.mismatches.len()
            ));
            for mismatch in &check.mismatches {
                out.push_str(&format!("  MISMATCH: {mismatch}\n"));
            }
        }
    }
    if report.is_ok() {
        out.push_str("REPLAY OK: history decisions and results reproduce from the capture\n");
    } else {
        out.push_str("REPLAY FAILED: see violations/mismatches above\n");
    }
    out
}

fn render_decision_row(row: &DecisionRow) -> String {
    let e = &row.evidence;
    let window = &e.window;
    let mut out = String::new();
    out.push_str(&format!(
        "  #{:<3} off={:<5} src={} sample_gen={} seq={:<5} at_ns={}\n",
        e.decision_id, row.record_offset, e.source, e.election_epoch, e.sequence, e.completed_at_ns
    ));
    out.push_str(&format!(
        "       window=W{} window_src={} window_gen={} members={}->{} cap={} span=[{:?}..{:?}]\n",
        window.window_id, window.source, window.election_epoch,
        window.members_before, window.members_after, window.capacity_samples,
        window.first_sample_time_ns, window.last_sample_time_ns
    ));
    out.push_str(&format!(
        "       delay={} median={} MAD={} threshold={} (floor={}, mad_k={}, test_applied={}) deviation={} policy={}/v{}\n",
        e.delay_ns, e.median_delay_ns, e.mad_delay_ns, e.threshold_ns,
        e.threshold_floor_ns, e.threshold_mad_multiplier, e.outlier_test_applied, e.deviation_ns,
        policy_name(e.policy_code), e.policy_generation
    ));
    match e.class {
        crate::servo::DecisionClass::Accepted => {
            out.push_str(&format!(
                "       => ACCEPTED into window; estimate revision {} references this decision\n",
                e.referenced_revision.map(|r| r.to_string()).unwrap_or_else(|| "?".into())
            ));
        }
        crate::servo::DecisionClass::StatisticalOutlier => {
            out.push_str(&format!(
                "       => REJECTED as statistical_outlier: |delay-median|={} > threshold={} = max(floor={}, {}*MAD={}); \
                 sample stays in capture but never enters the window or an estimate revision\n",
                e.deviation_ns, e.threshold_ns, e.threshold_floor_ns,
                e.threshold_mad_multiplier, e.mad_delay_ns
            ));
        }
        crate::servo::DecisionClass::NegativeDelay => {
            out.push_str(&format!(
                "       => REJECTED as negative_delay (input gate, separate from statistics): delay={} < 0; \
                 context window median={} MAD={} threshold={} was recorded but the sign gate fires first\n",
                e.delay_ns, e.median_delay_ns, e.mad_delay_ns, e.threshold_ns
            ));
        }
        crate::servo::DecisionClass::StaleGeneration => {
            out.push_str(&format!(
                "       => REJECTED as stale_generation (generation gate, separate from statistics): \
                 sample carries source={} gen={} seq={} but the active window is W{} source={} gen={}; \
                 the sample never reaches the median/MAD gate\n",
                e.source, e.election_epoch, e.sequence,
                window.window_id, window.source, window.election_epoch
            ));
        }
    }
    if let Some(offset) = row.estimate_offset {
        out.push_str(&format!("       persisted-before-estimate: decision_offset={} < estimate_record_offset={}\n", row.record_offset, offset));
    }
    out
}

pub fn render_view(view: &ViewReport, written_to: Option<&Path>) -> String {
    let counts = view.class_counts();
    let mut out = String::new();
    out.push_str(&format!("strategy view: {}\n", view.policy.label()));
    out.push_str(&format!(
        "parent={} parent_records={} parent_crc32={:08x} view_id={:016x}\n",
        view.parent_path, view.parent_records, view.parent_crc32, view.view_id()
    ));
    out.push_str(&format!(
        "recomputed samples={} accepted={} statistical_outlier={} negative_delay={} stale_generation={}; disposition changes vs history={}\n",
        view.entries.len(), counts.accepted, counts.statistical_outlier, counts.negative_delay,
        counts.stale_generation, view.disposition_changes
    ));
    out.push_str("per-sample view decisions (original history -> upgraded view):\n");
    for entry in &view.entries {
        let original = entry.original.map(|o| format!("{:?}/thr={}", o.disposition, o.threshold_ns))
            .unwrap_or_else(|| "no-history".into());
        let changed = if entry.disposition_changed { "  <-- DISPOSITION CHANGED" } else { "" };
        out.push_str(&format!(
            "  src={} gen={} seq={:<5} delay={:<9} original=[{}] -> view=[{:?}/thr={}]{}\n",
            entry.sample.key.source, entry.sample.key.epoch, entry.sample.key.sequence,
            entry.view.delay_ns, original, entry.view.disposition, entry.view.threshold_ns, changed
        ));
    }
    if let Some(path) = written_to {
        out.push_str(&format!(
            "view written to {} (new file; parent capture was opened read-only and is unchanged)\n",
            path.display()
        ));
    }
    out
}

fn policy_name(code: u8) -> &'static str {
    match code {
        crate::servo::POLICY_MEDIAN_MAD_V1 => "median-mad-window",
        crate::servo::POLICY_ROBUST_MAD_V2 => "robust-mad-window",
        _ => "unknown-policy",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::servo::{ServoConfig, Servo};
    use crate::trace::TraceWriter;
    use crate::types::ClockDomain;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_path(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("phasecompass-replay-{name}-{}-{}.pccap", std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()))
    }

    fn sample(source: u64, epoch: u64, seq: u16, delay: i64, offset: i64, time: i64) -> TimestampSample {
        TimestampSample {
            key: ExchangeKey { source: SourceId::from_u64(source), domain: 7, sequence: seq, epoch },
            timestamp_domain: ClockDomain::Simulated,
            t1_master_send: 0, t2_local_receive: 0, t3_local_send: 0, t4_master_receive: 0,
            sync_correction_ns: 0, delay_correction_ns: 0, offset_ns: offset,
            mean_path_delay_ns: delay, completed_at_ns: time,
        }
    }

    #[test]
    fn replay_reproduces_decisions_and_detects_ordering() {
        let path = temp_path("order");
        // The strategy manifest must describe the exact config that produced
        // the decisions; replay re-executes from that manifest.
        let config = ServoConfig { minimum_lock_samples: 4, delay_outlier_floor_ns: 20, ..ServoConfig::default() };
        let strategy = StrategyInfo::from_config(
            crate::servo::POLICY_MEDIAN_MAD_V1, "test-floor-20", 1, &config);
        let mut writer = TraceWriter::create(&path, TraceVersion::V3).unwrap();
        writer.append(&TraceEvent::Strategy(strategy.clone())).unwrap();
        let election = ElectionDecision { epoch: 1, previous: None, selected: Some(SourceId::from_u64(1)),
            reason: crate::elect::ElectionReason::Initial, at_ns: 0 };
        writer.append(&TraceEvent::Election(election)).unwrap();
        let mut servo = Servo::new_with_strategy(config, strategy);
        servo.select_source(Some(SourceId::from_u64(1)), 1, 0);
        for i in 0..4 {
            let s = sample(1, 1, i as u16, 100 + i as i64, 10 + i as i64, (i as i64 + 1) * 1_000_000_000);
            writer.append(&TraceEvent::Sample(s)).unwrap();
            let decision = servo.ingest(s);
            writer.append_durable(&TraceEvent::Decision { evidence: decision.evidence, estimate: decision.estimate }).unwrap();
            if let Some(est) = decision.estimate { writer.append(&TraceEvent::Estimate(est)).unwrap(); }
        }
        let spike = sample(1, 1, 9, 10_000, 12, 5_000_000_000);
        writer.append(&TraceEvent::Sample(spike)).unwrap();
        let decision = servo.ingest(spike);
        writer.append_durable(&TraceEvent::Decision { evidence: decision.evidence, estimate: decision.estimate }).unwrap();
        writer.flush_durable().unwrap();

        let report = replay_capture(&path).unwrap();
        assert!(report.violations.is_empty(), "{:?}", report.violations);
        let spike_row = report.decisions.iter().find(|r| r.evidence.sequence == 9).unwrap();
        assert_eq!(spike_row.evidence.disposition, SampleDisposition::DelayOutlier);
        assert_eq!(spike_row.evidence.threshold_ns, 20);
        assert!(spike_row.record_offset < spike_row.estimate_offset.unwrap_or(u64::MAX) || spike_row.estimate_offset.is_none());
        let check = report.strategy_check.as_ref().unwrap();
        assert_eq!(check.matched, check.ingested);
        assert!(report.is_ok());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn view_recompute_keeps_parent_bytes_untouched() {
        let input = temp_path("view-in");
        let mut writer = TraceWriter::create(&input, TraceVersion::V3).unwrap();
        writer.append(&TraceEvent::Strategy(StrategyInfo::median_mad_v1())).unwrap();
        writer.append(&TraceEvent::Election(ElectionDecision { epoch: 1, previous: None,
            selected: Some(SourceId::from_u64(1)), reason: crate::elect::ElectionReason::Initial, at_ns: 0 })).unwrap();
        let mut servo = Servo::new(StrategyInfo::median_mad_v1().config());
        servo.select_source(Some(SourceId::from_u64(1)), 1, 0);
        for i in 0..5 {
            let s = sample(1, 1, i as u16, 100, 10, (i as i64 + 1) * 1_000_000_000);
            writer.append(&TraceEvent::Sample(s)).unwrap();
            let d = servo.ingest(s);
            writer.append(&TraceEvent::Decision { evidence: d.evidence, estimate: d.estimate }).unwrap();
            if let Some(e) = d.estimate { writer.append(&TraceEvent::Estimate(e)).unwrap(); }
        }
        writer.flush_durable().unwrap();
        let before = std::fs::read(&input).unwrap();
        let view = recompute_view(&input, StrategyInfo::robust_mad_v2()).unwrap();
        assert_eq!(view.entries.len(), 5);
        assert!(view.entries.iter().all(|e| e.view.policy_code == crate::servo::POLICY_ROBUST_MAD_V2));
        let output = temp_path("view-out");
        write_view_capture(&output, &view).unwrap();
        let after = std::fs::read(&input).unwrap();
        assert_eq!(before, after, "parent capture bytes must not change during view computation");
        let view_report = replay_capture(&output).unwrap();
        assert!(view_report.is_ok(), "{:?} {:?}", view_report.violations, view_report.strategy_check);
        assert!(view_report.view_manifest.is_some());
        let _ = std::fs::remove_file(input);
        let _ = std::fs::remove_file(output);
    }
}
