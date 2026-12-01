use crate::correlate::TimestampSample;
use crate::types::{LockState, SampleDisposition, SourceId};
use std::collections::VecDeque;

#[derive(Clone, Debug)]
pub struct ServoConfig {
    pub window: usize,
    pub minimum_lock_samples: usize,
    pub delay_outlier_floor_ns: i64,
    pub delay_mad_multiplier: i64,
    pub step_threshold_ns: i64,
    pub max_frequency_ppb: i64,
    pub holdover_base_error_ns: u64,
    pub holdover_drift_ppb: u64,
}

impl Default for ServoConfig {
    fn default() -> Self {
        Self {
            window: 32,
            minimum_lock_samples: 6,
            delay_outlier_floor_ns: 50_000,
            delay_mad_multiplier: 6,
            step_threshold_ns: 50_000_000,
            max_frequency_ppb: 200_000,
            holdover_base_error_ns: 100_000,
            holdover_drift_ppb: 50_000,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdjustmentKind { None, Step, Slew }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Estimate {
    pub revision: u64,
    pub source: SourceId,
    pub election_epoch: u64,
    pub offset_ns: i64,
    pub mean_path_delay_ns: i64,
    pub frequency_ppb: i64,
    pub error_bound_ns: u64,
    pub state: LockState,
    pub adjustment: AdjustmentKind,
    pub sample_time_ns: i64,
}

/// Frozen baseline decision policy: rolling median + MAD outlier gate.
pub const POLICY_MEDIAN_MAD_V1: u8 = 1;
/// Upgraded view policy generation: tighter MAD multiplier and floor.
pub const POLICY_ROBUST_MAD_V2: u8 = 2;

/// Coarse, mutually exclusive reason class for a sample decision.
///
/// The statistical outlier gate is kept strictly separate from the input
/// validity gate (negative delay) and the source-generation gate (stale
/// election epoch), so an offline replay can explain *why* a sample did not
/// participate in clock discipline without conflating the causes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DecisionClass {
    /// Sample passed every gate and entered the window / revision.
    Accepted,
    /// Rejected by the median/MAD statistical outlier test.
    StatisticalOutlier,
    /// Rejected because its computed path delay is negative (invalid input).
    NegativeDelay,
    /// Rejected because the sample carries an older source-selection generation.
    StaleGeneration,
}

impl DecisionClass {
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Accepted => 0,
            Self::StatisticalOutlier => 1,
            Self::NegativeDelay => 2,
            Self::StaleGeneration => 3,
        }
    }

    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Accepted),
            1 => Some(Self::StatisticalOutlier),
            2 => Some(Self::NegativeDelay),
            3 => Some(Self::StaleGeneration),
            _ => None,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::StatisticalOutlier => "statistical_outlier",
            Self::NegativeDelay => "negative_delay",
            Self::StaleGeneration => "stale_generation",
        }
    }
}

impl From<SampleDisposition> for DecisionClass {
    fn from(disposition: SampleDisposition) -> Self {
        match disposition {
            SampleDisposition::Accepted => Self::Accepted,
            SampleDisposition::DelayOutlier => Self::StatisticalOutlier,
            SampleDisposition::NegativeDelay => Self::NegativeDelay,
            SampleDisposition::StaleEpoch | SampleDisposition::DomainMismatch | SampleDisposition::Duplicate => {
                Self::StaleGeneration
            }
        }
    }
}

/// Identity of the sliding statistical window a decision was evaluated in.
///
/// `window_id` is a servo-local instance id that increments every time a new
/// `(source, election epoch)` window opens. It is distinct from the source
/// selection generation (`election_epoch`) carried by the samples. The member
/// counts and time span let an offline reader pin down exactly which accepted
/// samples formed the median/MAD at decision time.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WindowIdentity {
    /// Monotonic window instance id (1-based); 0 means no source was selected.
    pub window_id: u64,
    /// Source the window belongs to (`SourceId::ZERO` when none selected).
    pub source: SourceId,
    /// Election / source-selection generation the window belongs to.
    pub election_epoch: u64,
    /// Configured maximum window length in samples.
    pub capacity_samples: u32,
    /// Accepted members held before this sample was evaluated.
    pub members_before: u32,
    /// Accepted members held after the decision (unchanged for a rejection).
    pub members_after: u32,
    pub first_sample_time_ns: Option<i64>,
    pub last_sample_time_ns: Option<i64>,
}

/// Full, durable evidence for one per-sample accept/reject decision.
///
/// This is the record written to the capture *before* the estimate revision
/// that an accepted decision produces. Reopening a capture replays these
/// decisions as authoritative history; a strategy upgrade may recompute a
/// separate view tagged with a different `policy_code`/`policy_generation`
/// but must never mutate the original records.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DecisionEvidence {
    /// Monotonic decision number within one servo instance (1-based).
    pub decision_id: u64,
    /// Source id carried by the sample itself.
    pub source: SourceId,
    /// Source-selection generation (election epoch) carried by the sample.
    pub election_epoch: u64,
    /// Clock domain number from the exchange key.
    pub domain: u8,
    /// 16-bit sequence of the sample (not used alone as identity).
    pub sequence: u16,
    pub completed_at_ns: i64,
    /// The sample's computed mean path delay under test.
    pub delay_ns: i64,
    pub disposition: SampleDisposition,
    /// Coarse separation of rejection causes.
    pub class: DecisionClass,
    /// Window identity and membership at decision time.
    pub window: WindowIdentity,
    /// Median path delay used by the gate (over the candidate-inclusive set
    /// for the statistical path; over the existing window for gate rejections).
    pub median_delay_ns: i64,
    /// Median absolute deviation used by the gate.
    pub mad_delay_ns: i64,
    /// Effective threshold `max(floor, mad * multiplier)` in nanoseconds.
    pub threshold_ns: i64,
    /// Configured absolute floor component of the threshold.
    pub threshold_floor_ns: i64,
    /// Configured MAD multiplier component.
    pub threshold_mad_multiplier: i64,
    /// `|candidate delay - median|`.
    pub deviation_ns: i64,
    /// Whether the statistical outlier test was actually applied.
    /// Gate rejections (negative delay / stale generation) keep `false` even
    /// though context statistics are recorded for explanation.
    pub outlier_test_applied: bool,
    /// Estimate revision produced by this decision (`None` for rejections).
    pub referenced_revision: Option<u64>,
    /// Policy family that produced the decision (`POLICY_*`).
    pub policy_code: u8,
    /// Strategy generation within the policy family.
    pub policy_generation: u32,
}

/// Immutable description of the decision strategy used to produce a capture
/// (or a derived view). Stored as a trace record so replay can re-execute the
/// exact original strategy instead of silently applying an upgraded one.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StrategyInfo {
    pub policy_code: u8,
    pub policy_name: String,
    pub generation: u32,
    pub window: u64,
    pub minimum_lock_samples: u64,
    pub delay_outlier_floor_ns: i64,
    pub delay_mad_multiplier: i64,
    pub step_threshold_ns: i64,
    pub max_frequency_ppb: i64,
    pub holdover_base_error_ns: u64,
    pub holdover_drift_ppb: u64,
}

impl StrategyInfo {
    /// The frozen baseline strategy shipped with the S11 baseline.
    pub fn median_mad_v1() -> Self {
        Self::from_config(POLICY_MEDIAN_MAD_V1, "median-mad-window", 1, &ServoConfig::default())
    }

    /// An upgraded strategy: a lower absolute floor and a tighter MAD
    /// multiplier. It only ever produces a separate view; history is untouched.
    pub fn robust_mad_v2() -> Self {
        let mut config = ServoConfig::default();
        config.delay_outlier_floor_ns = 25_000;
        config.delay_mad_multiplier = 4;
        config.minimum_lock_samples = 4;
        Self::from_config(POLICY_ROBUST_MAD_V2, "robust-mad-window", 2, &config)
    }

    pub fn from_config(policy_code: u8, policy_name: impl Into<String>, generation: u32, config: &ServoConfig) -> Self {
        Self {
            policy_code,
            policy_name: policy_name.into(),
            generation,
            window: config.window as u64,
            minimum_lock_samples: config.minimum_lock_samples as u64,
            delay_outlier_floor_ns: config.delay_outlier_floor_ns,
            delay_mad_multiplier: config.delay_mad_multiplier,
            step_threshold_ns: config.step_threshold_ns,
            max_frequency_ppb: config.max_frequency_ppb,
            holdover_base_error_ns: config.holdover_base_error_ns,
            holdover_drift_ppb: config.holdover_drift_ppb,
        }
    }

    pub fn config(&self) -> ServoConfig {
        ServoConfig {
            window: self.window as usize,
            minimum_lock_samples: self.minimum_lock_samples as usize,
            delay_outlier_floor_ns: self.delay_outlier_floor_ns,
            delay_mad_multiplier: self.delay_mad_multiplier,
            step_threshold_ns: self.step_threshold_ns,
            max_frequency_ppb: self.max_frequency_ppb,
            holdover_base_error_ns: self.holdover_base_error_ns,
            holdover_drift_ppb: self.holdover_drift_ppb,
        }
    }

    pub fn label(&self) -> String {
        format!("{}/v{}", self.policy_name, self.generation)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ServoDecision {
    pub disposition: SampleDisposition,
    pub estimate: Option<Estimate>,
    pub delay_median_ns: i64,
    pub delay_mad_ns: i64,
    /// Full durable evidence for this decision (window, threshold, generation,
    /// policy lineage and the referenced revision).
    pub evidence: DecisionEvidence,
}

pub struct Servo {
    config: ServoConfig,
    strategy: StrategyInfo,
    source: Option<SourceId>,
    epoch: u64,
    state: LockState,
    samples: VecDeque<TimestampSample>,
    revision: u64,
    latest: Option<Estimate>,
    last_good_time_ns: Option<i64>,
    rejected: u64,
    window_id: u64,
    decision_seq: u64,
}

impl Servo {
    pub fn new(config: ServoConfig) -> Self {
        Self::new_with_strategy(config, StrategyInfo::median_mad_v1())
    }

    pub fn new_with_strategy(config: ServoConfig, strategy: StrategyInfo) -> Self {
        Self {
            config, strategy, source: None, epoch: 0, state: LockState::FreeRun, samples: VecDeque::new(),
            revision: 0, latest: None, last_good_time_ns: None, rejected: 0,
            window_id: 0, decision_seq: 0,
        }
    }

    pub fn strategy(&self) -> &StrategyInfo { &self.strategy }

    pub fn select_source(&mut self, source: Option<SourceId>, epoch: u64, now_ns: i64) -> Option<Estimate> {
        if self.source == source && self.epoch == epoch { return self.latest; }
        self.source = source;
        self.epoch = epoch;
        self.samples.clear();
        // A new (source, generation) pair opens a fresh statistical window.
        self.window_id = self.window_id.saturating_add(1);
        self.state = if source.is_some() { LockState::Acquiring } else if self.latest.is_some() { LockState::Holdover } else { LockState::FreeRun };
        if source.is_some() {
            self.last_good_time_ns = None;
        }
        if self.state == LockState::Holdover {
            self.revision = self.revision.saturating_add(1);
            let previous = self.latest.unwrap();
            self.latest = Some(Estimate {
                revision: self.revision,
                state: LockState::Holdover,
                adjustment: AdjustmentKind::None,
                sample_time_ns: now_ns,
                error_bound_ns: previous.error_bound_ns.max(self.config.holdover_base_error_ns),
                ..previous
            });
        }
        self.latest
    }

    pub fn ingest(&mut self, sample: TimestampSample) -> ServoDecision {
        self.decision_seq = self.decision_seq.saturating_add(1);
        let decision_id = self.decision_seq;
        // Membership before this candidate is considered; rejection paths leave
        // the window unchanged, the accept path reports the post-push count.
        let members_before = self.samples.len() as u32;
        let window_before = self.window_identity(members_before, members_before);

        // Gate 1: source-selection generation. A sample from an older epoch is
        // a generation rejection, not a statistical anomaly.
        if self.source != Some(sample.key.source) || self.epoch != sample.key.epoch {
            self.rejected = self.rejected.saturating_add(1);
            let (median, mad, limit) = self.current_window_stats();
            let deviation = sample.mean_path_delay_ns.saturating_sub(median).abs();
            let evidence = self.make_evidence(
                decision_id, &sample, SampleDisposition::StaleEpoch, DecisionClass::StaleGeneration,
                window_before, median, mad, limit, deviation, false, None,
            );
            return ServoDecision {
                disposition: SampleDisposition::StaleEpoch, estimate: None,
                delay_median_ns: median, delay_mad_ns: mad, evidence,
            };
        }

        // Gate 2: physical validity of the computed path delay. Negative delay
        // is an input defect and is classified separately from MAD outliers.
        if sample.mean_path_delay_ns < 0 {
            self.rejected = self.rejected.saturating_add(1);
            let (median, mad, limit) = self.current_window_stats();
            let deviation = sample.mean_path_delay_ns.saturating_sub(median).abs();
            let evidence = self.make_evidence(
                decision_id, &sample, SampleDisposition::NegativeDelay, DecisionClass::NegativeDelay,
                window_before, median, mad, limit, deviation, false, None,
            );
            return ServoDecision {
                disposition: SampleDisposition::NegativeDelay, estimate: None,
                delay_median_ns: median, delay_mad_ns: mad, evidence,
            };
        }

        // Statistical path: statistics over the existing window plus candidate,
        // exactly as in the frozen baseline algorithm.
        let mut delays: Vec<i64> = self.samples.iter().map(|entry| entry.mean_path_delay_ns).collect();
        delays.push(sample.mean_path_delay_ns);
        let delay_median = median(&mut delays);
        let mut deviations: Vec<i64> = delays.iter().map(|delay| delay.saturating_sub(delay_median).abs()).collect();
        let mad = median(&mut deviations);
        let limit = self.config.delay_outlier_floor_ns.max(mad.saturating_mul(self.config.delay_mad_multiplier));
        let deviation = sample.mean_path_delay_ns.saturating_sub(delay_median).abs();
        let test_applied = self.samples.len() >= 4;
        if test_applied && deviation > limit {
            self.rejected = self.rejected.saturating_add(1);
            let evidence = self.make_evidence(
                decision_id, &sample, SampleDisposition::DelayOutlier, DecisionClass::StatisticalOutlier,
                window_before, delay_median, mad, limit, deviation, true, None,
            );
            return ServoDecision {
                disposition: SampleDisposition::DelayOutlier, estimate: None,
                delay_median_ns: delay_median, delay_mad_ns: mad, evidence,
            };
        }

        self.samples.push_back(sample);
        while self.samples.len() > self.config.window.max(2) { self.samples.pop_front(); }
        let estimate = self.recompute();
        let window_after = self.window_identity(members_before, self.samples.len() as u32);
        let evidence = self.make_evidence(
            decision_id, &sample, SampleDisposition::Accepted, DecisionClass::Accepted,
            window_after, delay_median, mad, limit, deviation, test_applied, Some(estimate.revision),
        );
        ServoDecision {
            disposition: SampleDisposition::Accepted, estimate: Some(estimate),
            delay_median_ns: delay_median, delay_mad_ns: mad, evidence,
        }
    }

    fn window_identity(&self, members_before: u32, members_after: u32) -> WindowIdentity {
        WindowIdentity {
            window_id: self.window_id,
            source: self.source.unwrap_or(SourceId::ZERO),
            election_epoch: self.epoch,
            capacity_samples: self.config.window.max(2) as u32,
            members_before,
            members_after,
            first_sample_time_ns: self.samples.front().map(|sample| sample.completed_at_ns),
            last_sample_time_ns: self.samples.back().map(|sample| sample.completed_at_ns),
        }
    }

    /// Median/MAD/effective threshold of the currently accepted window only
    /// (used as context for gate rejections so the record still carries the
    /// window's statistical state).
    fn current_window_stats(&self) -> (i64, i64, i64) {
        let mut delays: Vec<i64> = self.samples.iter().map(|entry| entry.mean_path_delay_ns).collect();
        let median_value = median(&mut delays);
        let mut deviations: Vec<i64> = self.samples.iter()
            .map(|entry| entry.mean_path_delay_ns.saturating_sub(median_value).abs())
            .collect();
        let mad_value = median(&mut deviations);
        let limit = self.config.delay_outlier_floor_ns.max(mad_value.saturating_mul(self.config.delay_mad_multiplier));
        (median_value, mad_value, limit)
    }

    #[allow(clippy::too_many_arguments)]
    fn make_evidence(
        &self,
        decision_id: u64,
        sample: &TimestampSample,
        disposition: SampleDisposition,
        class: DecisionClass,
        window: WindowIdentity,
        median_delay_ns: i64,
        mad_delay_ns: i64,
        threshold_ns: i64,
        deviation_ns: i64,
        outlier_test_applied: bool,
        referenced_revision: Option<u64>,
    ) -> DecisionEvidence {
        DecisionEvidence {
            decision_id,
            source: sample.key.source,
            election_epoch: sample.key.epoch,
            domain: sample.key.domain,
            sequence: sample.key.sequence,
            completed_at_ns: sample.completed_at_ns,
            delay_ns: sample.mean_path_delay_ns,
            disposition,
            class,
            window,
            median_delay_ns,
            mad_delay_ns,
            threshold_ns,
            threshold_floor_ns: self.config.delay_outlier_floor_ns,
            threshold_mad_multiplier: self.config.delay_mad_multiplier,
            deviation_ns,
            outlier_test_applied,
            referenced_revision,
            policy_code: self.strategy.policy_code,
            policy_generation: self.strategy.generation,
        }
    }

    fn recompute(&mut self) -> Estimate {
        let latest_sample = *self.samples.back().unwrap();
        let mut offsets: Vec<i64> = self.samples.iter().map(|sample| sample.offset_ns).collect();
        let mut delays: Vec<i64> = self.samples.iter().map(|sample| sample.mean_path_delay_ns).collect();
        let offset = median(&mut offsets);
        let delay = median(&mut delays);
        let frequency = regression_ppb(&self.samples).clamp(-self.config.max_frequency_ppb, self.config.max_frequency_ppb);
        self.state = if self.samples.len() >= self.config.minimum_lock_samples { LockState::Locked } else { LockState::Acquiring };
        let adjustment = if self.latest.is_none() || (self.state == LockState::Acquiring && offset.unsigned_abs() > self.config.step_threshold_ns as u64) {
            AdjustmentKind::Step
        } else {
            AdjustmentKind::Slew
        };
        let spread = offsets.iter().map(|value| value.saturating_sub(offset).abs() as u64).max().unwrap_or(0);
        let error_bound = spread.saturating_add(delay.max(0) as u64).saturating_add(1);
        self.revision = self.revision.saturating_add(1);
        let estimate = Estimate {
            revision: self.revision,
            source: latest_sample.key.source,
            election_epoch: latest_sample.key.epoch,
            offset_ns: offset,
            mean_path_delay_ns: delay,
            frequency_ppb: frequency,
            error_bound_ns: error_bound,
            state: self.state,
            adjustment,
            sample_time_ns: latest_sample.completed_at_ns,
        };
        self.last_good_time_ns = Some(latest_sample.completed_at_ns);
        self.latest = Some(estimate);
        estimate
    }

    pub fn tick(&mut self, now_ns: i64, source_timeout_ns: i64) -> Option<Estimate> {
        let latest = self.latest?;
        let last_good = self.last_good_time_ns?;
        if now_ns.saturating_sub(last_good) <= source_timeout_ns { return Some(latest); }
        let elapsed = now_ns.saturating_sub(last_good).max(0) as u64;
        let drift = ((elapsed as u128 * self.config.holdover_drift_ppb as u128) / 1_000_000_000) as u64;
        self.state = LockState::Holdover;
        self.revision = self.revision.saturating_add(1);
        let estimate = Estimate {
            revision: self.revision,
            state: LockState::Holdover,
            adjustment: AdjustmentKind::None,
            sample_time_ns: now_ns,
            error_bound_ns: latest.error_bound_ns.max(self.config.holdover_base_error_ns).saturating_add(drift),
            ..latest
        };
        self.latest = Some(estimate);
        Some(estimate)
    }

    pub fn latest(&self) -> Option<Estimate> { self.latest }
    pub fn state(&self) -> LockState { self.state }
    pub fn rejected_samples(&self) -> u64 { self.rejected }
    pub fn sample_count(&self) -> usize { self.samples.len() }
    /// Currently selected source generation, if any.
    pub fn active_source(&self) -> Option<SourceId> { self.source }
    pub fn active_epoch(&self) -> u64 { self.epoch }
    pub fn window_id(&self) -> u64 { self.window_id }
    pub fn decision_count(&self) -> u64 { self.decision_seq }
}

fn median(values: &mut [i64]) -> i64 {
    if values.is_empty() { return 0; }
    values.sort_unstable();
    let middle = values.len() / 2;
    if values.len() % 2 == 0 { values[middle - 1].saturating_add(values[middle]) / 2 } else { values[middle] }
}

fn regression_ppb(samples: &VecDeque<TimestampSample>) -> i64 {
    if samples.len() < 2 { return 0; }
    let first = samples.front().unwrap();
    let base_time = first.completed_at_ns as i128;
    let n = samples.len() as i128;
    let mut sum_x = 0i128;
    let mut sum_y = 0i128;
    let mut sum_xx = 0i128;
    let mut sum_xy = 0i128;
    for sample in samples {
        let x = sample.completed_at_ns as i128 - base_time;
        let y = sample.offset_ns as i128;
        sum_x += x;
        sum_y += y;
        sum_xx += x.saturating_mul(x);
        sum_xy += x.saturating_mul(y);
    }
    let numerator = n.saturating_mul(sum_xy).saturating_sub(sum_x.saturating_mul(sum_y));
    let denominator = n.saturating_mul(sum_xx).saturating_sub(sum_x.saturating_mul(sum_x));
    if denominator == 0 { 0 } else { (numerator.saturating_mul(1_000_000_000) / denominator).clamp(i64::MIN as i128, i64::MAX as i128) as i64 }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{ClockDomain, ExchangeKey};

    fn sample(sequence: u16, offset: i64, delay: i64, time: i64) -> TimestampSample {
        TimestampSample {
            key: ExchangeKey { source: SourceId::from_u64(1), domain: 1, sequence, epoch: 1 },
            timestamp_domain: ClockDomain::Simulated,
            t1_master_send: 0, t2_local_receive: 0, t3_local_send: 0, t4_master_receive: 0,
            sync_correction_ns: 0, delay_correction_ns: 0,
            offset_ns: offset, mean_path_delay_ns: delay, completed_at_ns: time,
        }
    }

    #[test]
    fn locks_and_rejects_delay_spike() {
        let mut servo = Servo::new(ServoConfig { minimum_lock_samples: 4, delay_outlier_floor_ns: 20, ..ServoConfig::default() });
        servo.select_source(Some(SourceId::from_u64(1)), 1, 0);
        for i in 0..4 { servo.ingest(sample(i, 10 + i as i64, 100 + i as i64, i as i64 * 1_000_000_000)); }
        assert_eq!(servo.state(), LockState::Locked);
        let decision = servo.ingest(sample(9, 12, 10_000, 5_000_000_000));
        assert_eq!(decision.disposition, SampleDisposition::DelayOutlier);
    }

    #[test]
    fn holdover_uncertainty_only_grows() {
        let mut servo = Servo::new(ServoConfig::default());
        servo.select_source(Some(SourceId::from_u64(1)), 1, 0);
        servo.ingest(sample(1, 10, 100, 0));
        let a = servo.tick(2_000_000_000, 1_000_000_000).unwrap();
        let b = servo.tick(4_000_000_000, 1_000_000_000).unwrap();
        assert!(b.error_bound_ns >= a.error_bound_ns);
    }

    #[test]
    fn decision_evidence_distinguishes_all_rejection_classes_and_windows() {
        let mut servo = Servo::new(ServoConfig::default());
        assert_eq!(servo.window_id(), 0);
        servo.select_source(Some(SourceId::from_u64(0x1001)), 1, 20_000_000);
        assert_eq!(servo.window_id(), 1);
        // Re-selecting the same (source, epoch) must not open a new window.
        servo.select_source(Some(SourceId::from_u64(0x1001)), 1, 21_000_000);
        assert_eq!(servo.window_id(), 1);

        let keyed = |source: u64, epoch: u64, seq: u16, delay: i64, at: i64| TimestampSample {
            key: ExchangeKey { source: SourceId::from_u64(source), domain: 7, sequence: seq, epoch },
            ..sample(seq, 0, delay, at)
        };

        for seq in 1..=6u16 {
            let decision = servo.ingest(keyed(0x1001, 1, seq, 100_000, seq as i64 * 1_000_000_000));
            assert_eq!(decision.evidence.class, DecisionClass::Accepted);
            assert_eq!(decision.evidence.window.window_id, 1);
            assert_eq!(decision.evidence.window.members_before, (seq - 1) as u32);
            assert_eq!(decision.evidence.window.members_after, seq as u32);
            assert_eq!(decision.evidence.policy_code, POLICY_MEDIAN_MAD_V1);
            assert_eq!(decision.evidence.policy_generation, 1);
            assert!(decision.evidence.referenced_revision.is_some());
        }

        let spike = servo.ingest(keyed(0x1001, 1, 7, 1_310_001, 7_002_600_000));
        assert_eq!(spike.evidence.class, DecisionClass::StatisticalOutlier);
        assert_eq!(spike.evidence.disposition, SampleDisposition::DelayOutlier);
        assert!(spike.evidence.outlier_test_applied);
        assert_eq!(spike.evidence.median_delay_ns, 100_000);
        assert_eq!(spike.evidence.mad_delay_ns, 0);
        assert_eq!(spike.evidence.threshold_floor_ns, 50_000);
        assert_eq!(spike.evidence.threshold_mad_multiplier, 6);
        assert_eq!(spike.evidence.threshold_ns, 50_000);
        assert_eq!(spike.evidence.deviation_ns, 1_210_001);
        assert_eq!(spike.evidence.referenced_revision, None);

        let negative = servo.ingest(keyed(0x1001, 1, 8, -60_000, 8_000_040_000));
        assert_eq!(negative.evidence.class, DecisionClass::NegativeDelay);
        assert_eq!(negative.evidence.disposition, SampleDisposition::NegativeDelay);
        assert!(!negative.evidence.outlier_test_applied);
        // Context statistics of the current window are still recorded.
        assert_eq!(negative.evidence.median_delay_ns, 100_000);
        assert_eq!(negative.evidence.threshold_ns, 50_000);
        assert_eq!(negative.evidence.referenced_revision, None);

        // Failover advances the source-selection generation and opens W2.
        servo.select_source(Some(SourceId::from_u64(0x2002)), 2, 10_000_000_000);
        assert_eq!(servo.window_id(), 2);

        let stale = servo.ingest(keyed(0x1001, 1, 99, 100_000, 10_500_000_000));
        assert_eq!(stale.evidence.class, DecisionClass::StaleGeneration);
        assert_eq!(stale.evidence.disposition, SampleDisposition::StaleEpoch);
        assert!(!stale.evidence.outlier_test_applied);
        // The evidence carries the SAMPLE's generation alongside the ACTIVE
        // window identity, which is what makes the rejection explainable.
        assert_eq!(stale.evidence.source, SourceId::from_u64(0x1001));
        assert_eq!(stale.evidence.election_epoch, 1);
        assert_eq!(stale.evidence.window.window_id, 2);
        assert_eq!(stale.evidence.window.source, SourceId::from_u64(0x2002));
        assert_eq!(stale.evidence.window.election_epoch, 2);
        assert_eq!(stale.evidence.referenced_revision, None);

        let backup_20 = servo.ingest(keyed(0x2002, 2, 20, 100_000, 11_000_200_000));
        assert_eq!(backup_20.evidence.class, DecisionClass::Accepted);
        assert_eq!(backup_20.evidence.window.window_id, 2);
        // The revision counter is monotonic across the generation boundary.
        assert_eq!(backup_20.evidence.referenced_revision, Some(7));
        let backup_21 = servo.ingest(keyed(0x2002, 2, 21, 100_000, 12_000_200_000));
        assert_eq!(backup_21.evidence.referenced_revision, Some(8));
        assert_eq!(servo.decision_count(), 11);
        assert_eq!(servo.active_source(), Some(SourceId::from_u64(0x2002)));
        assert_eq!(servo.active_epoch(), 2);
    }
}
