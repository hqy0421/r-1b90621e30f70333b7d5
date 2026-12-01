use phasecompass::replay::{recompute_view, replay_capture, render_replay, render_view};
use phasecompass::servo::StrategyInfo;
use std::fmt::{Display, Formatter};
use std::path::PathBuf;

#[derive(Debug)]
struct CliError(String);

impl Display for CliError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result { write!(f, "{}", self.0) }
}

impl std::error::Error for CliError {}

impl From<phasecompass::Error> for CliError {
    fn from(value: phasecompass::Error) -> Self { Self(value.to_string()) }
}

fn usage() {
    eprintln!(
        "usage:\n\
         \x20 phasecompass-lab <baseline|delay-step|source-failover|sequence-wrap|decision-catalog> [--trace FILE]\n\
         \x20 phasecompass-lab make-v1 FILE\n\
         \x20 phasecompass-lab inspect FILE\n\
         \x20 phasecompass-lab replay FILE [--dump]\n\
         \x20 phasecompass-lab view FILE [--policy <v1|v2|median-mad|robust-mad>] [--out FILE] [--floor-ns N] [--mad-multiplier N]\n\
         \x20 phasecompass-lab migrate-v1 INPUT OUTPUT SOURCE_HEX EPOCH"
    );
}

fn main() {
    if let Err(error) = run() { eprintln!("phasecompass-lab: {error}"); std::process::exit(1); }
}

fn run() -> Result<(), CliError> {
    let mut args = std::env::args().skip(1);
    let Some(command) = args.next() else { usage(); std::process::exit(2) };
    match command.as_str() {
        "baseline" | "delay-step" | "source-failover" | "sequence-wrap" | "decision-catalog" => {
            let mut trace = None;
            while let Some(arg) = args.next() {
                if arg == "--trace" { trace = args.next().map(PathBuf::from); }
                else { usage(); std::process::exit(2); }
            }
            let report = phasecompass::lab::run_scenario(&command, trace.as_deref())?;
            print!("{}", report.render());
        }
        "make-v1" => {
            let path = PathBuf::from(args.next().unwrap_or_else(|| { usage(); std::process::exit(2) }));
            println!("wrote {} v1 records to {}", phasecompass::lab::write_v1_sample(&path)?, path.display());
        }
        "inspect" => {
            let path = PathBuf::from(args.next().unwrap_or_else(|| { usage(); std::process::exit(2) }));
            let report = phasecompass::trace::inspect(&path)?;
            println!("valid_records={} valid_bytes={} truncated_at={:?} checksum_error_at={:?}",
                report.valid_records, report.valid_bytes, report.truncated_at, report.checksum_error_at);
        }
        "replay" => {
            let path = PathBuf::from(args.next().unwrap_or_else(|| { usage(); std::process::exit(2) }));
            let mut dump = false;
            for arg in args {
                match arg.as_str() {
                    "--dump" => dump = true,
                    _ => { usage(); std::process::exit(2); }
                }
            }
            if dump {
                let reader = phasecompass::trace::TraceReader::open(&path)?;
                let version = reader.version();
                let records = reader.read_all()?;
                println!("version={version:?} records={}", records.len());
                for record in records { println!("offset={} event={:?}", record.offset, record.event); }
                return Ok(());
            }
            let report = replay_capture(&path)?;
            print!("{}", render_replay(&report));
            if !report.is_ok() { std::process::exit(1); }
        }
        "view" => {
            let input = PathBuf::from(args.next().unwrap_or_else(|| { usage(); std::process::exit(2) }));
            let mut policy_name = "v2".to_string();
            let mut out: Option<PathBuf> = None;
            let mut floor_ns: Option<i64> = None;
            let mut mad_multiplier: Option<i64> = None;
            let mut rest = args.peekable();
            while let Some(arg) = rest.next() {
                match arg.as_str() {
                    "--policy" => {
                        policy_name = rest.next().unwrap_or_else(|| { usage(); std::process::exit(2) });
                    }
                    "--out" => { out = rest.next().map(PathBuf::from); }
                    "--floor-ns" => {
                        floor_ns = Some(rest.next().unwrap_or_else(|| { usage(); std::process::exit(2) })
                            .parse().unwrap_or_else(|_| { eprintln!("invalid --floor-ns"); std::process::exit(2) }));
                    }
                    "--mad-multiplier" => {
                        mad_multiplier = Some(rest.next().unwrap_or_else(|| { usage(); std::process::exit(2) })
                            .parse().unwrap_or_else(|_| { eprintln!("invalid --mad-multiplier"); std::process::exit(2) }));
                    }
                    _ => { usage(); std::process::exit(2); }
                }
            }
            let mut strategy = match policy_name.as_str() {
                "v1" | "median-mad" | "median-mad-window" | "original" => StrategyInfo::median_mad_v1(),
                "v2" | "robust-mad" | "robust-mad-window" | "upgraded" => StrategyInfo::robust_mad_v2(),
                other => return Err(CliError(format!("unknown policy {other}; expected v1 or v2"))),
            };
            if let Some(floor) = floor_ns { strategy.delay_outlier_floor_ns = floor; }
            if let Some(multiplier) = mad_multiplier { strategy.delay_mad_multiplier = multiplier; }
            let view = recompute_view(&input, strategy)?;
            if let Some(output) = &out {
                phasecompass::replay::write_view_capture(output, &view)?;
                print!("{}", render_view(&view, Some(output)));
            } else {
                print!("{}", render_view(&view, None));
                println!("(pass --out FILE to persist this derived view as a new capture; the parent is never modified)");
            }
        }
        "migrate-v1" => {
            let input = PathBuf::from(args.next().unwrap_or_else(|| { usage(); std::process::exit(2) }));
            let output = PathBuf::from(args.next().unwrap_or_else(|| { usage(); std::process::exit(2) }));
            let source_text = args.next().unwrap_or_else(|| { usage(); std::process::exit(2) });
            let source = u64::from_str_radix(source_text.trim_start_matches("0x"), 16)
                .map_err(|_| phasecompass::Error::InvalidData("invalid source hex".into()))?;
            let epoch: u64 = args.next().unwrap_or_else(|| { usage(); std::process::exit(2) }).parse()
                .map_err(|_| phasecompass::Error::InvalidData("invalid epoch".into()))?;
            println!("migrated {} records", phasecompass::trace::migrate_v1_to_v2(input, output,
                phasecompass::SourceId::from_u64(source), epoch)?);
        }
        _ => { usage(); std::process::exit(2); }
    }
    Ok(())
}
