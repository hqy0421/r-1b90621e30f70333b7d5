use crate::clock::ClockEvidence;
use crate::correlate::TimestampSample;
use crate::elect::{ElectionDecision, ElectionReason};
use crate::error::{Error, Result};
use crate::servo::{AdjustmentKind, DecisionClass, DecisionEvidence, Estimate, ServoDecision, StrategyInfo, WindowIdentity};
use crate::types::{ClockDomain, ExchangeKey, LockState, SampleDisposition, SourceId, Timestamp};
use crate::wire::crc32;
use std::fs::{File, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Seek, Write};
use std::path::{Path, PathBuf};

const FILE_MAGIC: [u8; 8] = *b"PCCAP\0\0\0";
const RECORD_MAGIC: [u8; 4] = *b"PCRD";
const FILE_HEADER_LEN: u64 = 16;
const RECORD_HEADER_LEN: usize = 16;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TraceVersion { V1, V2, V3 }

impl TraceVersion {
    fn as_u16(self) -> u16 { match self { Self::V1 => 1, Self::V2 => 2, Self::V3 => 3 } }
    fn from_u16(value: u16) -> Result<Self> {
        match value { 1 => Ok(Self::V1), 2 => Ok(Self::V2), 3 => Ok(Self::V3), other => Err(Error::UnsupportedVersion(other)) }
    }
}

/// Manifest marking a capture as a *derived strategy view*.
///
/// A view is computed separately from the historical decision ledger: it names
/// the parent capture and the policy that produced it. Writing a view never
/// modifies the parent file.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ViewManifest {
    /// Deterministic view identity (derived from parent checksum + policy).
    pub view_id: u64,
    pub parent_path: String,
    pub parent_records: u64,
    /// CRC-32 of the parent capture bytes at view-creation time.
    pub parent_crc32: u32,
    pub strategy: StrategyInfo,
    pub detail: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TraceEvent {
    Sample(TimestampSample),
    Election(ElectionDecision),
    Servo { decision: ServoDecision },
    Estimate(Estimate),
    Clock(ClockEvidence),
    Marker { code: u16, at_ns: i64, detail: String },
    /// V3 authoritative per-sample decision with full window/stat/threshold
    /// /generation evidence. It is always persisted (durably) before the
    /// `Estimate` revision record it references.
    Decision { evidence: DecisionEvidence, estimate: Option<Estimate> },
    /// V3 strategy descriptor for the decisions written by this writer.
    Strategy(StrategyInfo),
    /// V3 marker for a derived, separately-computed strategy view.
    ViewManifest(ViewManifest),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TraceRecord {
    pub offset: u64,
    pub event: TraceEvent,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryReport {
    pub valid_records: usize,
    pub valid_bytes: u64,
    pub truncated_at: Option<u64>,
    pub checksum_error_at: Option<u64>,
}

pub struct TraceWriter {
    path: PathBuf,
    version: TraceVersion,
    writer: BufWriter<File>,
    next_sequence: u64,
}

impl TraceWriter {
    pub fn create(path: impl AsRef<Path>, version: TraceVersion) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let mut file = OpenOptions::new().create(true).truncate(true).write(true).open(&path)?;
        file.write_all(&FILE_MAGIC)?;
        file.write_all(&version.as_u16().to_be_bytes())?;
        file.write_all(&0u16.to_be_bytes())?;
        file.write_all(&0u32.to_be_bytes())?;
        file.sync_all()?;
        Ok(Self { path, version, writer: BufWriter::new(file), next_sequence: 0 })
    }

    pub fn append(&mut self, event: &TraceEvent) -> Result<u64> {
        let payload = encode_event(event, self.version)?;
        let offset = self.writer.stream_position()?;
        let checksum = crc32(&payload);
        self.writer.write_all(&RECORD_MAGIC)?;
        self.writer.write_all(&self.next_sequence.to_be_bytes())?;
        self.writer.write_all(&(payload.len() as u32).to_be_bytes())?;
        self.writer.write_all(&payload)?;
        self.writer.write_all(&checksum.to_be_bytes())?;
        self.next_sequence = self.next_sequence.saturating_add(1);
        Ok(offset)
    }

    /// Append a record and force its bytes to stable storage before returning.
    ///
    /// The discipline pipeline uses this for decision records: the accept/reject
    /// decision (and the revision it references) is durable before the
    /// downstream `Estimate` revision record is appended.
    pub fn append_durable(&mut self, event: &TraceEvent) -> Result<u64> {
        let offset = self.append(event)?;
        self.flush_durable()?;
        Ok(offset)
    }

    pub fn flush_durable(&mut self) -> Result<()> {
        self.writer.flush()?;
        self.writer.get_ref().sync_data()?;
        Ok(())
    }

    pub fn path(&self) -> &Path { &self.path }
}

pub struct TraceReader {
    version: TraceVersion,
    reader: BufReader<File>,
    offset: u64,
    expected_sequence: u64,
}

impl TraceReader {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let mut file = File::open(path)?;
        let mut header = [0u8; FILE_HEADER_LEN as usize];
        file.read_exact(&mut header)?;
        if header[0..8] != FILE_MAGIC { return Err(Error::InvalidData("bad capture magic".into())); }
        let version = TraceVersion::from_u16(u16::from_be_bytes(header[8..10].try_into().unwrap()))?;
        Ok(Self { version, reader: BufReader::new(file), offset: FILE_HEADER_LEN, expected_sequence: 0 })
    }

    pub fn version(&self) -> TraceVersion { self.version }

    pub fn next_record(&mut self) -> Result<Option<TraceRecord>> {
        let record_offset = self.offset;
        let mut header = [0u8; RECORD_HEADER_LEN];
        let mut read = 0usize;
        while read < header.len() {
            match self.reader.read(&mut header[read..]) {
                Ok(0) if read == 0 => return Ok(None),
                Ok(0) => return Err(Error::TraceTruncated { offset: record_offset + read as u64 }),
                Ok(size) => read += size,
                Err(error) => return Err(error.into()),
            }
        }
        if header[0..4] != RECORD_MAGIC { return Err(Error::InvalidData(format!("bad record magic at {record_offset}"))); }
        let sequence = u64::from_be_bytes(header[4..12].try_into().unwrap());
        if sequence != self.expected_sequence {
            return Err(Error::InvalidData(format!("record sequence {sequence} at {record_offset}; expected {}", self.expected_sequence)));
        }
        let length = u32::from_be_bytes(header[12..16].try_into().unwrap()) as usize;
        if length > 4 * 1024 * 1024 { return Err(Error::InvalidData("trace record too large".into())); }
        let mut payload = vec![0u8; length];
        if let Err(error) = self.reader.read_exact(&mut payload) {
            if error.kind() == std::io::ErrorKind::UnexpectedEof { return Err(Error::TraceTruncated { offset: record_offset }); }
            return Err(error.into());
        }
        let mut checksum_bytes = [0u8; 4];
        if self.reader.read_exact(&mut checksum_bytes).is_err() { return Err(Error::TraceTruncated { offset: record_offset }); }
        let expected = u32::from_be_bytes(checksum_bytes);
        let actual = crc32(&payload);
        if expected != actual { return Err(Error::Checksum { expected, actual }); }
        let event = decode_event(&payload, self.version)?;
        self.offset = record_offset + RECORD_HEADER_LEN as u64 + length as u64 + 4;
        self.expected_sequence = self.expected_sequence.saturating_add(1);
        Ok(Some(TraceRecord { offset: record_offset, event }))
    }

    pub fn read_all(mut self) -> Result<Vec<TraceRecord>> {
        let mut records = Vec::new();
        while let Some(record) = self.next_record()? { records.push(record); }
        Ok(records)
    }
}

pub fn inspect(path: impl AsRef<Path>) -> Result<RecoveryReport> {
    let mut reader = TraceReader::open(path)?;
    let mut records = 0usize;
    let mut valid_bytes = FILE_HEADER_LEN;
    loop {
        match reader.next_record() {
            Ok(Some(record)) => { records += 1; valid_bytes = reader.offset; let _ = record; }
            Ok(None) => return Ok(RecoveryReport { valid_records: records, valid_bytes, truncated_at: None, checksum_error_at: None }),
            Err(Error::TraceTruncated { offset }) => return Ok(RecoveryReport { valid_records: records, valid_bytes, truncated_at: Some(offset), checksum_error_at: None }),
            Err(Error::Checksum { .. }) => return Ok(RecoveryReport { valid_records: records, valid_bytes, truncated_at: None, checksum_error_at: Some(valid_bytes) }),
            Err(error) => return Err(error),
        }
    }
}

pub fn repair_truncated(path: impl AsRef<Path>) -> Result<RecoveryReport> {
    let report = inspect(&path)?;
    if report.truncated_at.is_some() {
        OpenOptions::new().write(true).open(path)?.set_len(report.valid_bytes)?;
    }
    Ok(report)
}

pub fn migrate_v1_to_v2(input: impl AsRef<Path>, output: impl AsRef<Path>, fixed_source: SourceId, epoch: u64) -> Result<usize> {
    let reader = TraceReader::open(input)?;
    if reader.version() != TraceVersion::V1 { return Err(Error::InvalidData("migration input is not v1".into())); }
    let records = reader.read_all()?;
    let mut writer = TraceWriter::create(output, TraceVersion::V2)?;
    for record in &records {
        let event = match record.event.clone() {
            TraceEvent::Sample(mut sample) => {
                sample.key.source = fixed_source;
                sample.key.epoch = epoch;
                TraceEvent::Sample(sample)
            }
            other => other,
        };
        writer.append(&event)?;
    }
    writer.flush_durable()?;
    Ok(records.len())
}

fn encode_event(event: &TraceEvent, version: TraceVersion) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(160);
    match event {
        TraceEvent::Sample(sample) => {
            out.push(1);
            // The sample identity triple was introduced in V2 and is carried
            // unchanged by every later version (including the V3 decision
            // ledger), so the Decision<->Sample join can use the real key.
            if version != TraceVersion::V1 {
                out.extend_from_slice(&sample.key.source.0);
                out.extend_from_slice(&sample.key.epoch.to_be_bytes());
                out.push(sample.key.domain);
            }
            out.extend_from_slice(&sample.key.sequence.to_be_bytes());
            out.push(sample.timestamp_domain as u8);
            for value in [sample.t1_master_send, sample.t2_local_receive, sample.t3_local_send, sample.t4_master_receive,
                sample.sync_correction_ns, sample.delay_correction_ns, sample.offset_ns, sample.mean_path_delay_ns, sample.completed_at_ns] {
                out.extend_from_slice(&value.to_be_bytes());
            }
        }
        TraceEvent::Election(decision) => {
            if version == TraceVersion::V1 { return Err(Error::InvalidData("v1 cannot store election decisions".into())); }
            out.push(2);
            put_optional_source(&mut out, decision.previous);
            put_optional_source(&mut out, decision.selected);
            out.extend_from_slice(&decision.epoch.to_be_bytes());
            out.push(match decision.reason { ElectionReason::Initial => 0, ElectionReason::BetterDataset => 1,
                ElectionReason::ActiveTimedOut => 2, ElectionReason::ActiveQuarantined => 3, ElectionReason::Recovery => 4 });
            out.extend_from_slice(&decision.at_ns.to_be_bytes());
        }
        TraceEvent::Servo { decision } => {
            if version == TraceVersion::V1 { return Err(Error::InvalidData("v1 cannot store servo decisions".into())); }
            out.push(3);
            out.push(decision.disposition.as_u8());
            out.extend_from_slice(&decision.delay_median_ns.to_be_bytes());
            out.extend_from_slice(&decision.delay_mad_ns.to_be_bytes());
            out.push(decision.estimate.is_some() as u8);
            if let Some(estimate) = decision.estimate { put_estimate(&mut out, estimate); }
        }
        TraceEvent::Estimate(estimate) => { out.push(4); put_estimate(&mut out, *estimate); }
        TraceEvent::Clock(evidence) => {
            if version == TraceVersion::V1 { return Err(Error::InvalidData("v1 cannot store clock evidence".into())); }
            out.push(5);
            out.push(evidence.raw.domain as u8);
            out.extend_from_slice(&evidence.raw.nanos.to_be_bytes());
            out.extend_from_slice(&evidence.corrected_ns.to_be_bytes());
            out.extend_from_slice(&evidence.error_bound_ns.to_be_bytes());
            out.extend_from_slice(&evidence.estimate_revision.to_be_bytes());
            out.extend_from_slice(&evidence.source.0);
            out.extend_from_slice(&evidence.election_epoch.to_be_bytes());
            out.push(evidence.state.as_u8());
        }
        TraceEvent::Marker { code, at_ns, detail } => {
            out.push(6);
            out.extend_from_slice(&code.to_be_bytes());
            out.extend_from_slice(&at_ns.to_be_bytes());
            put_string(&mut out, detail)?;
        }
        TraceEvent::Decision { evidence, estimate } => {
            if version != TraceVersion::V3 {
                return Err(Error::InvalidData("full decision evidence requires trace v3".into()));
            }
            out.push(7);
            put_decision_evidence(&mut out, *evidence);
            out.push(estimate.is_some() as u8);
            if let Some(estimate) = estimate { put_estimate(&mut out, *estimate); }
        }
        TraceEvent::Strategy(strategy) => {
            if version != TraceVersion::V3 {
                return Err(Error::InvalidData("strategy manifest requires trace v3".into()));
            }
            out.push(8);
            put_strategy(&mut out, strategy)?;
        }
        TraceEvent::ViewManifest(manifest) => {
            if version != TraceVersion::V3 {
                return Err(Error::InvalidData("view manifest requires trace v3".into()));
            }
            out.push(9);
            out.extend_from_slice(&manifest.view_id.to_be_bytes());
            put_string(&mut out, &manifest.parent_path)?;
            out.extend_from_slice(&manifest.parent_records.to_be_bytes());
            out.extend_from_slice(&manifest.parent_crc32.to_be_bytes());
            put_strategy(&mut out, &manifest.strategy)?;
            put_string(&mut out, &manifest.detail)?;
        }
    }
    Ok(out)
}

fn put_string(out: &mut Vec<u8>, value: &str) -> Result<()> {
    let bytes = value.as_bytes();
    if bytes.len() > u16::MAX as usize { return Err(Error::InvalidData("trace string too long".into())); }
    out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

fn put_strategy(out: &mut Vec<u8>, strategy: &StrategyInfo) -> Result<()> {
    out.push(strategy.policy_code);
    put_string(out, &strategy.policy_name)?;
    out.extend_from_slice(&strategy.generation.to_be_bytes());
    out.extend_from_slice(&strategy.window.to_be_bytes());
    out.extend_from_slice(&strategy.minimum_lock_samples.to_be_bytes());
    out.extend_from_slice(&strategy.delay_outlier_floor_ns.to_be_bytes());
    out.extend_from_slice(&strategy.delay_mad_multiplier.to_be_bytes());
    out.extend_from_slice(&strategy.step_threshold_ns.to_be_bytes());
    out.extend_from_slice(&strategy.max_frequency_ppb.to_be_bytes());
    out.extend_from_slice(&strategy.holdover_base_error_ns.to_be_bytes());
    out.extend_from_slice(&strategy.holdover_drift_ppb.to_be_bytes());
    Ok(())
}

fn put_decision_evidence(out: &mut Vec<u8>, evidence: DecisionEvidence) {
    out.extend_from_slice(&evidence.decision_id.to_be_bytes());
    out.extend_from_slice(&evidence.source.0);
    out.extend_from_slice(&evidence.election_epoch.to_be_bytes());
    out.push(evidence.domain);
    out.extend_from_slice(&evidence.sequence.to_be_bytes());
    out.extend_from_slice(&evidence.completed_at_ns.to_be_bytes());
    out.extend_from_slice(&evidence.delay_ns.to_be_bytes());
    out.push(evidence.disposition.as_u8());
    out.push(evidence.class.as_u8());
    let window = evidence.window;
    out.extend_from_slice(&window.window_id.to_be_bytes());
    out.extend_from_slice(&window.source.0);
    out.extend_from_slice(&window.election_epoch.to_be_bytes());
    out.extend_from_slice(&window.capacity_samples.to_be_bytes());
    out.extend_from_slice(&window.members_before.to_be_bytes());
    out.extend_from_slice(&window.members_after.to_be_bytes());
    put_optional_i64(out, window.first_sample_time_ns);
    put_optional_i64(out, window.last_sample_time_ns);
    out.extend_from_slice(&evidence.median_delay_ns.to_be_bytes());
    out.extend_from_slice(&evidence.mad_delay_ns.to_be_bytes());
    out.extend_from_slice(&evidence.threshold_ns.to_be_bytes());
    out.extend_from_slice(&evidence.threshold_floor_ns.to_be_bytes());
    out.extend_from_slice(&evidence.threshold_mad_multiplier.to_be_bytes());
    out.extend_from_slice(&evidence.deviation_ns.to_be_bytes());
    out.push(evidence.outlier_test_applied as u8);
    out.push(evidence.policy_code);
    out.extend_from_slice(&evidence.policy_generation.to_be_bytes());
    put_optional_u64(out, evidence.referenced_revision);
}

fn put_optional_i64(out: &mut Vec<u8>, value: Option<i64>) {
    out.push(value.is_some() as u8);
    if let Some(value) = value { out.extend_from_slice(&value.to_be_bytes()); }
}

fn put_optional_u64(out: &mut Vec<u8>, value: Option<u64>) {
    out.push(value.is_some() as u8);
    if let Some(value) = value { out.extend_from_slice(&value.to_be_bytes()); }
}

fn decode_event(input: &[u8], version: TraceVersion) -> Result<TraceEvent> {
    if input.is_empty() { return Err(Error::InvalidData("empty trace event".into())); }
    let kind = input[0];
    let mut cursor = Cursor::new(&input[1..]);
    match kind {
        1 => {
            let (source, epoch, domain) = if version != TraceVersion::V1 {
                (SourceId(cursor.array::<8>()?), cursor.u64()?, cursor.u8()?)
            } else { (SourceId::ZERO, 0, 0) };
            let sequence = cursor.u16()?;
            let timestamp_domain = ClockDomain::from_u8(cursor.u8()?).ok_or_else(|| Error::InvalidData("sample domain".into()))?;
            let values = [cursor.i64()?, cursor.i64()?, cursor.i64()?, cursor.i64()?, cursor.i64()?, cursor.i64()?, cursor.i64()?, cursor.i64()?, cursor.i64()?];
            Ok(TraceEvent::Sample(TimestampSample {
                key: ExchangeKey { source, domain, sequence, epoch }, timestamp_domain,
                t1_master_send: values[0], t2_local_receive: values[1], t3_local_send: values[2], t4_master_receive: values[3],
                sync_correction_ns: values[4], delay_correction_ns: values[5], offset_ns: values[6], mean_path_delay_ns: values[7], completed_at_ns: values[8],
            }))
        }
        2 => {
            let previous = cursor.optional_source()?;
            let selected = cursor.optional_source()?;
            let epoch = cursor.u64()?;
            let reason = match cursor.u8()? { 0 => ElectionReason::Initial, 1 => ElectionReason::BetterDataset,
                2 => ElectionReason::ActiveTimedOut, 3 => ElectionReason::ActiveQuarantined, 4 => ElectionReason::Recovery,
                _ => return Err(Error::InvalidData("election reason".into())) };
            Ok(TraceEvent::Election(ElectionDecision { epoch, previous, selected, reason, at_ns: cursor.i64()? }))
        }
        3 => {
            let disposition = SampleDisposition::from_u8(cursor.u8()?).ok_or_else(|| Error::InvalidData("sample disposition".into()))?;
            let delay_median_ns = cursor.i64()?;
            let delay_mad_ns = cursor.i64()?;
            let estimate = if cursor.u8()? == 0 { None } else { Some(cursor.estimate()?) };
            // Compact legacy decision records (v1/v2 and the compact companion
            // in v3) do not carry window/threshold evidence; synthesize a
            // marker evidence so the struct stays uniform.
            let evidence = legacy_evidence(disposition, delay_median_ns, delay_mad_ns, estimate.as_ref());
            Ok(TraceEvent::Servo { decision: ServoDecision { disposition, estimate, delay_median_ns, delay_mad_ns, evidence } })
        }
        4 => Ok(TraceEvent::Estimate(cursor.estimate()?)),
        5 => {
            let domain = ClockDomain::from_u8(cursor.u8()?).ok_or_else(|| Error::InvalidData("clock domain".into()))?;
            Ok(TraceEvent::Clock(ClockEvidence { raw: Timestamp::new(domain, cursor.i64()?), corrected_ns: cursor.i64()?,
                error_bound_ns: cursor.u64()?, estimate_revision: cursor.u64()?, source: SourceId(cursor.array::<8>()?),
                election_epoch: cursor.u64()?, state: LockState::from_u8(cursor.u8()?).ok_or_else(|| Error::InvalidData("lock state".into()))? }))
        }
        6 => {
            let code = cursor.u16()?;
            let at_ns = cursor.i64()?;
            let length = cursor.u16()? as usize;
            let detail = String::from_utf8(cursor.bytes(length)?.to_vec()).map_err(|_| Error::InvalidData("marker utf8".into()))?;
            Ok(TraceEvent::Marker { code, at_ns, detail })
        }
        7 => {
            let evidence = cursor.decision_evidence()?;
            let estimate = if cursor.u8()? == 0 { None } else { Some(cursor.estimate()?) };
            Ok(TraceEvent::Decision { evidence, estimate })
        }
        8 => Ok(TraceEvent::Strategy(cursor.strategy()?)),
        9 => {
            let view_id = cursor.u64()?;
            let parent_path = cursor.string()?;
            let parent_records = cursor.u64()?;
            let parent_crc32 = cursor.u32()?;
            let strategy = cursor.strategy()?;
            let detail = cursor.string()?;
            Ok(TraceEvent::ViewManifest(ViewManifest { view_id, parent_path, parent_records, parent_crc32, strategy, detail }))
        }
        _ => Err(Error::InvalidData(format!("unknown trace event {kind}"))),
    }
}

fn legacy_evidence(
    disposition: SampleDisposition,
    median: i64,
    mad: i64,
    estimate: Option<&Estimate>,
) -> DecisionEvidence {
    DecisionEvidence {
        decision_id: 0,
        source: estimate.map_or(SourceId::ZERO, |e| e.source),
        election_epoch: estimate.map_or(0, |e| e.election_epoch),
        domain: 0,
        sequence: 0,
        completed_at_ns: estimate.map_or(0, |e| e.sample_time_ns),
        delay_ns: 0,
        disposition,
        class: disposition.into(),
        window: WindowIdentity {
            window_id: 0, source: SourceId::ZERO, election_epoch: 0, capacity_samples: 0,
            members_before: 0, members_after: 0, first_sample_time_ns: None, last_sample_time_ns: None,
        },
        median_delay_ns: median,
        mad_delay_ns: mad,
        threshold_ns: 0,
        threshold_floor_ns: 0,
        threshold_mad_multiplier: 0,
        deviation_ns: 0,
        outlier_test_applied: false,
        referenced_revision: estimate.map(|e| e.revision),
        policy_code: 0,
        policy_generation: 0,
    }
}

fn put_optional_source(out: &mut Vec<u8>, source: Option<SourceId>) {
    out.push(source.is_some() as u8);
    if let Some(source) = source { out.extend_from_slice(&source.0); }
}

fn put_estimate(out: &mut Vec<u8>, estimate: Estimate) {
    out.extend_from_slice(&estimate.revision.to_be_bytes());
    out.extend_from_slice(&estimate.source.0);
    out.extend_from_slice(&estimate.election_epoch.to_be_bytes());
    out.extend_from_slice(&estimate.offset_ns.to_be_bytes());
    out.extend_from_slice(&estimate.mean_path_delay_ns.to_be_bytes());
    out.extend_from_slice(&estimate.frequency_ppb.to_be_bytes());
    out.extend_from_slice(&estimate.error_bound_ns.to_be_bytes());
    out.push(estimate.state.as_u8());
    out.push(match estimate.adjustment { AdjustmentKind::None => 0, AdjustmentKind::Step => 1, AdjustmentKind::Slew => 2 });
    out.extend_from_slice(&estimate.sample_time_ns.to_be_bytes());
}

struct Cursor<'a> { input: &'a [u8], position: usize }

impl<'a> Cursor<'a> {
    fn new(input: &'a [u8]) -> Self { Self { input, position: 0 } }
    fn bytes(&mut self, length: usize) -> Result<&'a [u8]> {
        let end = self.position.checked_add(length).ok_or_else(|| Error::InvalidData("cursor overflow".into()))?;
        if end > self.input.len() { return Err(Error::InvalidData("short event payload".into())); }
        let bytes = &self.input[self.position..end]; self.position = end; Ok(bytes)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N]> { Ok(self.bytes(N)?.try_into().unwrap()) }
    fn u8(&mut self) -> Result<u8> { Ok(self.array::<1>()?[0]) }
    fn u16(&mut self) -> Result<u16> { Ok(u16::from_be_bytes(self.array()?)) }
    fn u32(&mut self) -> Result<u32> { Ok(u32::from_be_bytes(self.array()?)) }
    fn u64(&mut self) -> Result<u64> { Ok(u64::from_be_bytes(self.array()?)) }
    fn i64(&mut self) -> Result<i64> { Ok(i64::from_be_bytes(self.array()?)) }
    fn string(&mut self) -> Result<String> {
        let length = self.u16()? as usize;
        String::from_utf8(self.bytes(length)?.to_vec()).map_err(|_| Error::InvalidData("trace string utf8".into()))
    }
    fn optional_i64(&mut self) -> Result<Option<i64>> { Ok(if self.u8()? == 0 { None } else { Some(self.i64()?) }) }
    fn optional_u64(&mut self) -> Result<Option<u64>> { Ok(if self.u8()? == 0 { None } else { Some(self.u64()?) }) }
    fn optional_source(&mut self) -> Result<Option<SourceId>> { Ok(if self.u8()? == 0 { None } else { Some(SourceId(self.array()?)) }) }
    fn strategy(&mut self) -> Result<StrategyInfo> {
        let policy_code = self.u8()?;
        let policy_name = self.string()?;
        let generation = self.u32()?;
        Ok(StrategyInfo {
            policy_code, policy_name, generation,
            window: self.u64()?,
            minimum_lock_samples: self.u64()?,
            delay_outlier_floor_ns: self.i64()?,
            delay_mad_multiplier: self.i64()?,
            step_threshold_ns: self.i64()?,
            max_frequency_ppb: self.i64()?,
            holdover_base_error_ns: self.u64()?,
            holdover_drift_ppb: self.u64()?,
        })
    }
    fn decision_evidence(&mut self) -> Result<DecisionEvidence> {
        let decision_id = self.u64()?;
        let source = SourceId(self.array::<8>()?);
        let election_epoch = self.u64()?;
        let domain = self.u8()?;
        let sequence = self.u16()?;
        let completed_at_ns = self.i64()?;
        let delay_ns = self.i64()?;
        let disposition = SampleDisposition::from_u8(self.u8()?).ok_or_else(|| Error::InvalidData("sample disposition".into()))?;
        let class = DecisionClass::from_u8(self.u8()?).ok_or_else(|| Error::InvalidData("decision class".into()))?;
        let window = WindowIdentity {
            window_id: self.u64()?,
            source: SourceId(self.array::<8>()?),
            election_epoch: self.u64()?,
            capacity_samples: self.u32()?,
            members_before: self.u32()?,
            members_after: self.u32()?,
            first_sample_time_ns: self.optional_i64()?,
            last_sample_time_ns: self.optional_i64()?,
        };
        Ok(DecisionEvidence {
            decision_id, source, election_epoch, domain, sequence, completed_at_ns, delay_ns,
            disposition, class, window,
            median_delay_ns: self.i64()?,
            mad_delay_ns: self.i64()?,
            threshold_ns: self.i64()?,
            threshold_floor_ns: self.i64()?,
            threshold_mad_multiplier: self.i64()?,
            deviation_ns: self.i64()?,
            outlier_test_applied: self.u8()? != 0,
            policy_code: self.u8()?,
            policy_generation: self.u32()?,
            referenced_revision: self.optional_u64()?,
        })
    }
    fn estimate(&mut self) -> Result<Estimate> {
        let revision = self.u64()?;
        let source = SourceId(self.array()?);
        let election_epoch = self.u64()?;
        let offset_ns = self.i64()?;
        let mean_path_delay_ns = self.i64()?;
        let frequency_ppb = self.i64()?;
        let error_bound_ns = self.u64()?;
        let state = LockState::from_u8(self.u8()?).ok_or_else(|| Error::InvalidData("estimate state".into()))?;
        let adjustment = match self.u8()? { 0 => AdjustmentKind::None, 1 => AdjustmentKind::Step, 2 => AdjustmentKind::Slew,
            _ => return Err(Error::InvalidData("estimate adjustment".into())) };
        let sample_time_ns = self.i64()?;
        Ok(Estimate { revision, source, election_epoch, offset_ns, mean_path_delay_ns, frequency_ppb, error_bound_ns, state, adjustment, sample_time_ns })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_path(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("phasecompass-{name}-{}-{}.cap", std::process::id(), SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()))
    }

    fn sample() -> TimestampSample {
        TimestampSample { key: ExchangeKey { source: SourceId::from_u64(7), domain: 1, sequence: 9, epoch: 3 },
            timestamp_domain: ClockDomain::Simulated, t1_master_send: 1, t2_local_receive: 2, t3_local_send: 3, t4_master_receive: 4,
            sync_correction_ns: 5, delay_correction_ns: 6, offset_ns: 7, mean_path_delay_ns: 8, completed_at_ns: 9 }
    }

    #[test]
    fn v2_round_trip_and_truncation_report() {
        let path = temp_path("v2");
        let mut writer = TraceWriter::create(&path, TraceVersion::V2).unwrap();
        writer.append(&TraceEvent::Sample(sample())).unwrap();
        writer.append(&TraceEvent::Marker { code: 4, at_ns: 5, detail: "done".into() }).unwrap();
        writer.flush_durable().unwrap();
        assert_eq!(TraceReader::open(&path).unwrap().read_all().unwrap().len(), 2);
        std::fs::OpenOptions::new().write(true).open(&path).unwrap().set_len(40).unwrap();
        assert!(inspect(&path).unwrap().truncated_at.is_some());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn v1_migration_keeps_timestamps_and_assigns_identity() {
        let input = temp_path("v1");
        let output = temp_path("v2-migrated");
        let mut v1 = TraceWriter::create(&input, TraceVersion::V1).unwrap();
        v1.append(&TraceEvent::Sample(sample())).unwrap();
        v1.flush_durable().unwrap();
        migrate_v1_to_v2(&input, &output, SourceId::from_u64(99), 4).unwrap();
        let records = TraceReader::open(&output).unwrap().read_all().unwrap();
        let TraceEvent::Sample(migrated) = &records[0].event else { panic!() };
        assert_eq!(migrated.key.source, SourceId::from_u64(99));
        assert_eq!(migrated.t1_master_send, 1);
        let _ = std::fs::remove_file(input); let _ = std::fs::remove_file(output);
    }
}
