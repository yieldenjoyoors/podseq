//! Soak harness core: the journal, the drill scheduler, the health fold, and
//! the day digests.
//!
//! Everything here is host-independent decision logic. The runner binary
//! (`bin/soak.rs`) wires it to the live compose stack; these pieces run
//! offline and are fully unit-tested.
//!
//! Shape rules carried over from the protocol:
//! - The journal is append-only JSONL facts; soak state (open incidents, due
//!   drills) is always DERIVED by folding the facts, never stored as state —
//!   the same derived-not-stored rule the halt semantics use.
//! - A drill "cadence" counts only SUCCESSFUL runs: a failed drill is re-run
//!   at the next check, and its failure surfaces in the digests.

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

/// Milliseconds in one UTC day.
pub const MS_PER_DAY: u64 = 86_400_000;
/// Milliseconds in one hour.
pub const HOUR_MS: u64 = 3_600_000;

/// The two drills the soak cadence drives.
///
/// - `rotation` (K4): the hot-swap ceremony, daily.
/// - `halt_recovery` (K2): sequencer stop → full-node halt verdict →
///   recovery, weekly. More invasive: it stops the sequencer, so the runner
///   schedules it only when no rotation ladder is in flight.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DrillKind {
    Rotation,
    HaltRecovery,
}

/// One finished drill attempt. A drill spanning a UTC-day boundary is
/// recorded on its END day.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DrillRecord {
    pub drill: DrillKind,
    pub started_ms: u64,
    pub finished_ms: u64,
    pub ok: bool,
    pub note: String,
}

/// One health pass. `ok: false` opens or extends an incident; the next pass
/// with `ok: true` closes it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HealthRecord {
    pub at_ms: u64,
    pub ok: bool,
    pub detail: String,
}

/// One immutable journal fact.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SoakEntry {
    Drill(DrillRecord),
    Health(HealthRecord),
    SoakEnd { at_ms: u64 },
}

impl SoakEntry {
    /// The entry's timestamp. A drill records on its finished time.
    pub fn at_ms(&self) -> u64 {
        match self {
            SoakEntry::Drill(d) => d.finished_ms,
            SoakEntry::Health(h) => h.at_ms,
            SoakEntry::SoakEnd { at_ms } => *at_ms,
        }
    }
}

/// Append-only JSONL journal. `open` loads existing facts; `append` writes
/// one line and then updates the in-memory view.
#[derive(Debug)]
pub struct SoakJournal {
    path: PathBuf,
    entries: Vec<SoakEntry>,
}

impl SoakJournal {
    /// Opens (or creates) the journal at `path`. A malformed line aborts the
    /// open with the line number: a silently-truncated journal would fold
    /// into wrong incident and cadence conclusions downstream.
    pub fn open(path: &Path) -> Result<Self> {
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
        };
        let mut entries = Vec::new();
        for (i, line) in text.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            let entry: SoakEntry = serde_json::from_str(line).with_context(|| {
                format!("{} line {} is not a soak entry", path.display(), i + 1)
            })?;
            entries.push(entry);
        }
        Ok(Self {
            path: path.to_path_buf(),
            entries,
        })
    }

    /// Appends one entry: serialized as a single JSON line, flushed, then
    /// added to the in-memory view.
    pub fn append(&mut self, entry: SoakEntry) -> Result<()> {
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .with_context(|| format!("opening {}", self.path.display()))?;
        let line = serde_json::to_string(&entry).context("serializing the journal entry")?;
        writeln!(file, "{line}").context("writing the journal line")?;
        file.flush().context("flushing the journal")?;
        self.entries.push(entry);
        Ok(())
    }

    /// The facts loaded so far, in journal (append) order.
    pub fn entries(&self) -> &[SoakEntry] {
        &self.entries
    }
}

/// Drill cadence: rotation daily, halt-recovery weekly. The runner checks
/// after every health pass and runs what is due.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DrillPolicy {
    pub rotation_ms: u64,
    pub halt_ms: u64,
}

impl Default for DrillPolicy {
    fn default() -> Self {
        Self {
            rotation_ms: 24 * HOUR_MS,
            halt_ms: 7 * MS_PER_DAY,
        }
    }
}

/// Which drills are due at `now_ms`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DueDrills {
    pub rotation: bool,
    pub halt: bool,
}

/// A drill is due when its kind has no SUCCESSFUL run within its period:
/// never-run means due immediately; a failed run does not satisfy the
/// cadence (the next check re-runs it). Downtime catch-up is automatic —
/// both drills can be due at once after a gap, and the runner orders
/// rotation first (the halt drill stops the sequencer).
pub fn drills_due(entries: &[SoakEntry], now_ms: u64, policy: &DrillPolicy) -> DueDrills {
    let last_ok = |kind: DrillKind| {
        entries.iter().rev().find_map(|e| match e {
            SoakEntry::Drill(d) if d.drill == kind && d.ok => Some(d.finished_ms),
            _ => None,
        })
    };
    let is_due =
        |last: Option<u64>, period: u64| last.is_none_or(|t| now_ms.saturating_sub(t) >= period);
    DueDrills {
        rotation: is_due(last_ok(DrillKind::Rotation), policy.rotation_ms),
        halt: is_due(last_ok(DrillKind::HaltRecovery), policy.halt_ms),
    }
}

/// One incident: a maximal run of consecutive failed health passes.
/// Interleaved drill or digest entries do not interrupt the run — only a
/// passing health pass is recovery evidence.
#[derive(Debug, Clone, PartialEq)]
pub struct Incident {
    pub opened_ms: u64,
    pub closed_ms: Option<u64>,
    pub failing_passes: usize,
    pub last_detail: String,
}

/// The health fold over a journal.
#[derive(Debug, Clone, PartialEq)]
pub struct HealthReport {
    pub passes: usize,
    pub failures: usize,
    pub incidents: Vec<Incident>,
    /// Incidents with no closing pass — the soak's unrecovered failures.
    /// The Phase-1 exit criterion reads this count: zero.
    pub open_incidents: usize,
}

/// The most recent incident with no closing pass, if any.
fn open_incident(report: &mut HealthReport) -> Option<&mut Incident> {
    report
        .incidents
        .iter_mut()
        .rev()
        .find(|i| i.closed_ms.is_none())
}

/// Folds the health records into passes, failures, and incidents.
pub fn health_report(entries: &[SoakEntry]) -> HealthReport {
    let mut report = HealthReport {
        passes: 0,
        failures: 0,
        incidents: Vec::new(),
        open_incidents: 0,
    };
    for entry in entries {
        let SoakEntry::Health(h) = entry else {
            continue;
        };
        if h.ok {
            report.passes += 1;
            if let Some(inc) = open_incident(&mut report) {
                inc.closed_ms = Some(h.at_ms);
            }
        } else {
            report.failures += 1;
            match open_incident(&mut report) {
                Some(inc) => {
                    inc.failing_passes += 1;
                    inc.last_detail.clone_from(&h.detail);
                }
                None => report.incidents.push(Incident {
                    opened_ms: h.at_ms,
                    closed_ms: None,
                    failing_passes: 1,
                    last_detail: h.detail.clone(),
                }),
            }
        }
    }
    report.open_incidents = report
        .incidents
        .iter()
        .filter(|i| i.closed_ms.is_none())
        .count();
    report
}

/// One UTC day's digest line, for the daily report and the exit summary.
#[derive(Debug, Clone, PartialEq)]
pub struct DayDigest {
    pub day: String,
    pub passes: usize,
    pub failures: usize,
    pub rotation_drills_ok: usize,
    pub halt_drills_ok: usize,
    pub drills_failed: usize,
    pub incidents_opened: usize,
    pub incidents_closed: usize,
    /// Incidents live at the day boundary (opened before it, closed at or
    /// after it).
    pub incidents_open_eod: usize,
    /// Longest span with no journal entry inside the day (interior gaps
    /// only, so a soak that started mid-day does not count its own start).
    pub longest_gap_ms: u64,
    pub first_ms: Option<u64>,
    pub last_ms: Option<u64>,
}

/// Aggregates one UTC day ("YYYY-MM-DD", as [`utc_day`] renders).
pub fn day_digest(entries: &[SoakEntry], day: &str) -> Result<DayDigest> {
    let start = day_start_ms(day)?;
    let end = start + MS_PER_DAY;
    let in_window = |t: u64| t >= start && t < end;

    let mut digest = DayDigest {
        day: day.to_string(),
        passes: 0,
        failures: 0,
        rotation_drills_ok: 0,
        halt_drills_ok: 0,
        drills_failed: 0,
        incidents_opened: 0,
        incidents_closed: 0,
        incidents_open_eod: 0,
        longest_gap_ms: 0,
        first_ms: None,
        last_ms: None,
    };

    let mut stamps: Vec<u64> = Vec::new();
    for entry in entries {
        let t = entry.at_ms();
        if !in_window(t) {
            continue;
        }
        stamps.push(t);
        match entry {
            SoakEntry::Health(h) => {
                if h.ok {
                    digest.passes += 1;
                } else {
                    digest.failures += 1;
                }
            }
            SoakEntry::Drill(d) => match (d.ok, d.drill) {
                (true, DrillKind::Rotation) => digest.rotation_drills_ok += 1,
                (true, DrillKind::HaltRecovery) => digest.halt_drills_ok += 1,
                (false, _) => digest.drills_failed += 1,
            },
            SoakEntry::SoakEnd { .. } => {}
        }
    }
    digest.first_ms = stamps.iter().min().copied();
    digest.last_ms = stamps.iter().max().copied();
    stamps.sort_unstable();
    for pair in stamps.windows(2) {
        digest.longest_gap_ms = digest.longest_gap_ms.max(pair[1] - pair[0]);
    }

    for inc in &health_report(entries).incidents {
        if in_window(inc.opened_ms) {
            digest.incidents_opened += 1;
        }
        if inc.closed_ms.is_some_and(in_window) {
            digest.incidents_closed += 1;
        }
        let live_at_boundary = inc.opened_ms < end && inc.closed_ms.is_none_or(|c| c >= end);
        if live_at_boundary {
            digest.incidents_open_eod += 1;
        }
    }
    Ok(digest)
}

/// Counts over the whole journal, for the exit summary and daily reports.
/// The Phase-1 exit criterion reads `open_incidents`: it must be zero when
/// the soak ends.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct SoakSummary {
    pub rotation_drills_ok: usize,
    pub rotation_drills_failed: usize,
    pub halt_drills_ok: usize,
    pub halt_drills_failed: usize,
    pub passes: usize,
    pub failures: usize,
    pub incidents_total: usize,
    pub incidents_recovered: usize,
    pub open_incidents: usize,
    pub first_ms: Option<u64>,
    pub last_ms: Option<u64>,
}

impl SoakSummary {
    /// The multi-line report the runner prints at shutdown.
    pub fn render(&self) -> String {
        let span = match (self.first_ms, self.last_ms) {
            (Some(first), Some(last)) => format!("{} .. {}", utc_day(first), utc_day(last)),
            _ => "empty journal".to_string(),
        };
        format!(
            "rotation drills: {} ok, {} failed\n\
             halt/recovery drills: {} ok, {} failed\n\
             health passes: {}, failures: {}\n\
             incidents: {} total, {} recovered, {} open\n\
             span: {span}",
            self.rotation_drills_ok,
            self.rotation_drills_failed,
            self.halt_drills_ok,
            self.halt_drills_failed,
            self.passes,
            self.failures,
            self.incidents_total,
            self.incidents_recovered,
            self.open_incidents,
        )
    }
}

/// Folds the whole journal into [`SoakSummary`] counts.
pub fn soak_summary(entries: &[SoakEntry]) -> SoakSummary {
    let mut summary = SoakSummary::default();
    for entry in entries {
        summary.first_ms = Some(match summary.first_ms {
            Some(first) => first.min(entry.at_ms()),
            None => entry.at_ms(),
        });
        summary.last_ms = Some(match summary.last_ms {
            Some(last) => last.max(entry.at_ms()),
            None => entry.at_ms(),
        });
        match entry {
            SoakEntry::Drill(d) => match (d.drill, d.ok) {
                (DrillKind::Rotation, true) => summary.rotation_drills_ok += 1,
                (DrillKind::Rotation, false) => summary.rotation_drills_failed += 1,
                (DrillKind::HaltRecovery, true) => summary.halt_drills_ok += 1,
                (DrillKind::HaltRecovery, false) => summary.halt_drills_failed += 1,
            },
            SoakEntry::Health(h) => {
                if h.ok {
                    summary.passes += 1;
                } else {
                    summary.failures += 1;
                }
            }
            SoakEntry::SoakEnd { .. } => {}
        }
    }
    let report = health_report(entries);
    summary.incidents_total = report.incidents.len();
    summary.incidents_recovered = report.incidents.len() - report.open_incidents;
    summary.open_incidents = report.open_incidents;
    summary
}

/// The UTC calendar day of `ms` since the epoch, "YYYY-MM-DD".
pub fn utc_day(ms: u64) -> String {
    let (y, m, d) = civil_from_days((ms / MS_PER_DAY) as i64);
    format!("{y:04}-{m:02}-{d:02}")
}

/// The day's start in ms since the epoch, from "YYYY-MM-DD".
fn day_start_ms(day: &str) -> Result<u64> {
    let parts: Vec<&str> = day.split('-').collect();
    if parts.len() != 3 || parts[0].len() != 4 || parts[1].len() != 2 || parts[2].len() != 2 {
        bail!("malformed UTC day {day:?}: expected YYYY-MM-DD");
    }
    let year: i64 = parts[0].parse().context("year")?;
    let month: u32 = parts[1].parse().context("month")?;
    let day: u32 = parts[2].parse().context("day")?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        bail!("malformed UTC day {day:?}: month or day out of range");
    }
    Ok(
        u64::try_from(days_from_civil(year, month, day)).expect("non-negative day count")
            * MS_PER_DAY,
    )
}

/// Days-since-epoch to civil date (H. Hinnant's algorithm; no calendar deps).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Civil date to days-since-epoch (inverse of [`civil_from_days`]).
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let mp = if m > 2 { m - 3 } else { m + 9 } as u64;
    let doy = (153 * mp + 2) / 5 + u64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}

#[cfg(test)]
mod tests;
