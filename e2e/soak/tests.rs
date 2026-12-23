//! Unit tests for the soak core. Every test names the behavior it pins.

use super::*;

const DAY_2026_12_31_MS: u64 = 1_798_675_200_000;
const DAY_2027_01_01_MS: u64 = 1_798_761_600_000;
const DAY_2027_01_02_MS: u64 = 1_798_848_000_000;
const DAY_2024_02_29_MS: u64 = 1_709_164_800_000;

fn health(ms: u64, ok: bool, detail: &str) -> SoakEntry {
    SoakEntry::Health(HealthRecord {
        at_ms: ms,
        ok,
        detail: detail.to_string(),
    })
}

fn drill(kind: DrillKind, started_ms: u64, finished_ms: u64, ok: bool) -> SoakEntry {
    SoakEntry::Drill(DrillRecord {
        drill: kind,
        started_ms,
        finished_ms,
        ok,
        note: "test".to_string(),
    })
}

// ---------- journal ----------

#[test]
fn journal_roundtrips_and_survives_reopen() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("soak.jsonl");

    let mut j = SoakJournal::open(&path).expect("open fresh");
    assert!(
        j.entries().is_empty(),
        "a fresh journal must be empty, not an error"
    );
    j.append(health(DAY_2026_12_31_MS, true, "first"))
        .expect("append 1");
    j.append(drill(
        DrillKind::Rotation,
        DAY_2026_12_31_MS,
        DAY_2026_12_31_MS + 60_000,
        true,
    ))
    .expect("append 2");

    let raw = std::fs::read_to_string(&path).expect("raw journal");
    assert_eq!(raw.lines().count(), 2, "one JSON line per entry");

    let reopened = SoakJournal::open(&path).expect("reopen");
    assert_eq!(reopened.entries().len(), 2, "reopen loads both facts");
    assert_eq!(
        reopened.entries()[0],
        health(DAY_2026_12_31_MS, true, "first")
    );
    assert_eq!(
        reopened.entries()[1],
        drill(
            DrillKind::Rotation,
            DAY_2026_12_31_MS,
            DAY_2026_12_31_MS + 60_000,
            true
        )
    );
}

#[test]
fn journal_names_the_corrupt_line() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("soak.jsonl");
    let good = health(1_000, true, "ok");
    std::fs::write(
        &path,
        format!(
            "{}\nnot json at all\n",
            serde_json::to_string(&good).expect("serialize")
        ),
    )
    .expect("seed");

    let err = format!("{}", SoakJournal::open(&path).expect_err("must fail"));
    assert!(
        err.contains("line 2"),
        "the error must name the offending line: {err}"
    );
}

// ---------- drill scheduler ----------

#[test]
fn fresh_soak_has_both_drills_due() {
    let due = drills_due(&[], DAY_2026_12_31_MS, &DrillPolicy::default());
    assert!(
        due.rotation && due.halt,
        "never-run drills are due now: {due:?}"
    );
}

#[test]
fn rotation_repeats_after_a_full_day() {
    let policy = DrillPolicy::default();
    let done = drill(
        DrillKind::Rotation,
        DAY_2026_12_31_MS,
        DAY_2026_12_31_MS + 300_000,
        true,
    );
    let entries = [done];

    let before = drills_due(
        &entries,
        DAY_2026_12_31_MS + 300_000 + 24 * HOUR_MS - 1,
        &policy,
    );
    assert!(!before.rotation, "23h59m59s after success is not yet due");

    let at = drills_due(
        &entries,
        DAY_2026_12_31_MS + 300_000 + 24 * HOUR_MS,
        &policy,
    );
    assert!(
        at.rotation,
        "exactly 24h after success the daily drill is due"
    );
    assert!(
        at.halt,
        "a rotation success is not halt evidence: the weekly drill stays due"
    );
}

#[test]
fn failed_drill_does_not_satisfy_the_cadence() {
    let policy = DrillPolicy::default();
    let failed = drill(
        DrillKind::Rotation,
        DAY_2026_12_31_MS,
        DAY_2026_12_31_MS + 60_000,
        false,
    );
    let entries = [failed];

    let due = drills_due(&entries, DAY_2026_12_31_MS + 120_000, &policy);
    assert!(
        due.rotation,
        "a failed drill must be re-run at the next check"
    );
}

#[test]
fn halt_drill_weekly_and_independent_of_rotation() {
    let policy = DrillPolicy::default();
    let halt = drill(
        DrillKind::HaltRecovery,
        DAY_2026_12_31_MS,
        DAY_2026_12_31_MS + 900_000,
        true,
    );
    let entries = [halt];

    let before = drills_due(
        &entries,
        DAY_2026_12_31_MS + 900_000 + 7 * MS_PER_DAY - 1,
        &policy,
    );
    assert!(!before.halt, "a day under the weekly period is not yet due");

    let after = drills_due(
        &entries,
        DAY_2026_12_31_MS + 900_000 + 7 * MS_PER_DAY,
        &policy,
    );
    assert!(
        after.halt,
        "the weekly drill is due a full week after success"
    );
    assert!(
        after.rotation,
        "a halt success is not rotation evidence: the daily drill stays due"
    );
}

#[test]
fn downtime_catch_up_marks_both_due() {
    let policy = DrillPolicy::default();
    let day9 = DAY_2026_12_31_MS + 9 * MS_PER_DAY;
    let entries = [
        drill(
            DrillKind::Rotation,
            DAY_2026_12_31_MS,
            DAY_2026_12_31_MS + 60_000,
            true,
        ),
        drill(
            DrillKind::HaltRecovery,
            DAY_2026_12_31_MS + HOUR_MS,
            DAY_2026_12_31_MS + 2 * HOUR_MS,
            true,
        ),
    ];
    let due = drills_due(&entries, day9, &policy);
    assert!(
        due.rotation && due.halt,
        "nine idle days must catch up both cadences: {due:?}"
    );
}

// ---------- health fold ----------

#[test]
fn consecutive_failures_form_one_incident_closed_by_a_pass() {
    let t0 = DAY_2026_12_31_MS;
    let entries = [
        health(t0, true, "ok"),
        health(t0 + HOUR_MS, false, "rpc down"),
        health(t0 + 2 * HOUR_MS, false, "still down"),
        health(t0 + 3 * HOUR_MS, false, "third fail"),
        health(t0 + 4 * HOUR_MS, true, "back"),
        health(t0 + 5 * HOUR_MS, true, "steady"),
    ];
    let report = health_report(&entries);
    assert_eq!(report.passes, 3);
    assert_eq!(report.failures, 3);
    assert_eq!(
        report.incidents.len(),
        1,
        "one run of failures = one incident"
    );
    let inc = &report.incidents[0];
    assert_eq!(inc.opened_ms, t0 + HOUR_MS);
    assert_eq!(
        inc.closed_ms,
        Some(t0 + 4 * HOUR_MS),
        "the passing pass closes it"
    );
    assert_eq!(inc.failing_passes, 3);
    assert_eq!(inc.last_detail, "third fail");
    assert_eq!(report.open_incidents, 0, "closed incident is not open");
}

#[test]
fn trailing_failures_stay_open() {
    let t0 = DAY_2026_12_31_MS;
    let entries = [health(t0, true, "ok"), health(t0 + HOUR_MS, false, "down")];
    let report = health_report(&entries);
    assert_eq!(report.incidents.len(), 1);
    assert_eq!(report.incidents[0].closed_ms, None);
    assert_eq!(
        report.open_incidents, 1,
        "an unclosed incident is the exit gate"
    );
}

#[test]
fn interleaved_drills_do_not_interrupt_an_incident() {
    let t0 = DAY_2026_12_31_MS;
    let entries = [
        health(t0, false, "down"),
        drill(DrillKind::Rotation, t0 + 60_000, t0 + 120_000, true),
        health(t0 + 2 * HOUR_MS, false, "still down"),
        health(t0 + 3 * HOUR_MS, true, "back"),
    ];
    let report = health_report(&entries);
    assert_eq!(
        report.incidents.len(),
        1,
        "a drill between two failing passes is not recovery evidence"
    );
    assert_eq!(report.incidents[0].failing_passes, 2);
    assert_eq!(report.incidents[0].closed_ms, Some(t0 + 3 * HOUR_MS));
}

#[test]
fn second_failure_run_is_a_fresh_incident() {
    let t0 = DAY_2026_12_31_MS;
    let entries = [
        health(t0, false, "a"),
        health(t0 + HOUR_MS, true, "ok"),
        health(t0 + 2 * HOUR_MS, false, "b"),
    ];
    let report = health_report(&entries);
    assert_eq!(
        report.incidents.len(),
        2,
        "recovered then failed again = two incidents"
    );
    assert_eq!(report.incidents[0].closed_ms, Some(t0 + HOUR_MS));
    assert_eq!(report.incidents[1].opened_ms, t0 + 2 * HOUR_MS);
    assert_eq!(report.open_incidents, 1);
}

#[test]
fn empty_and_entry_free_journals_fold_clean() {
    let report = health_report(&[]);
    assert_eq!(
        report,
        HealthReport {
            passes: 0,
            failures: 0,
            incidents: Vec::new(),
            open_incidents: 0,
        },
        "an empty soak has no incidents"
    );
    let drills_only = [drill(DrillKind::Rotation, 0, 60_000, true)];
    let report = health_report(&drills_only);
    assert_eq!(report.passes, 0, "drill records are not health evidence");
    assert_eq!(report.failures, 0);
}

// ---------- day digests ----------

#[test]
fn digest_aggregates_one_utc_day() {
    let d = DAY_2026_12_31_MS;
    let entries = [
        health(d + HOUR_MS, true, "ok"),
        health(d + 2 * HOUR_MS, false, "down"),
        drill(
            DrillKind::Rotation,
            d + 3 * HOUR_MS,
            d + 3 * HOUR_MS + 60_000,
            true,
        ),
        health(d + 4 * HOUR_MS, true, "back"),
        drill(
            DrillKind::HaltRecovery,
            d + 5 * HOUR_MS,
            d + 5 * HOUR_MS + 300_000,
            true,
        ),
        drill(
            DrillKind::Rotation,
            d + 6 * HOUR_MS,
            d + 6 * HOUR_MS + 60_000,
            false,
        ),
        // next day's entries must not bleed in
        health(DAY_2027_01_01_MS + HOUR_MS, false, "next day"),
        drill(
            DrillKind::Rotation,
            DAY_2027_01_01_MS,
            DAY_2027_01_01_MS + 60_000,
            true,
        ),
    ];
    let digest = day_digest(&entries, "2026-12-31").expect("digest");
    assert_eq!(digest.day, "2026-12-31");
    assert_eq!(digest.passes, 2);
    assert_eq!(digest.failures, 1);
    assert_eq!(digest.rotation_drills_ok, 1);
    assert_eq!(digest.halt_drills_ok, 1);
    assert_eq!(digest.drills_failed, 1);
    assert_eq!(digest.incidents_opened, 1);
    assert_eq!(digest.incidents_closed, 1);
    assert_eq!(
        digest.incidents_open_eod, 0,
        "the day's incident closed inside the day"
    );
    assert_eq!(digest.first_ms, Some(d + HOUR_MS));
    assert_eq!(digest.last_ms, Some(d + 6 * HOUR_MS + 60_000));
}

#[test]
fn digest_counts_an_incident_still_open_at_the_day_boundary() {
    let d = DAY_2026_12_31_MS;
    let entries = [
        health(d + HOUR_MS, false, "down"),
        health(DAY_2027_01_01_MS + 2 * HOUR_MS, true, "back next day"),
    ];
    let digest = day_digest(&entries, "2026-12-31").expect("digest");
    assert_eq!(digest.incidents_opened, 1);
    assert_eq!(
        digest.incidents_closed, 0,
        "the closing pass is next day's fact"
    );
    assert_eq!(
        digest.incidents_open_eod, 1,
        "an incident crossing midnight is open at end of day"
    );
    let next = day_digest(&entries, "2027-01-01").expect("digest");
    assert_eq!(next.incidents_opened, 0, "it opened the previous day");
    assert_eq!(next.incidents_closed, 1);
}

#[test]
fn digest_measures_the_longest_interior_gap() {
    let d = DAY_2026_12_31_MS;
    let hour = HOUR_MS;
    // gap of 90 min between the first two entries; smaller gaps after.
    let entries = [
        health(d + hour, true, "ok"),
        health(d + hour + 90 * 60_000, true, "ok"),
        health(d + hour + 100 * 60_000, true, "ok"),
    ];
    let digest = day_digest(&entries, "2026-12-31").expect("digest");
    assert_eq!(
        digest.longest_gap_ms,
        90 * 60_000,
        "the longest interior gap is the downtime evidence"
    );
}

#[test]
fn digest_on_a_soak_starting_midday_has_no_interior_gap() {
    let d = DAY_2026_12_31_MS;
    let entries = [health(d + 14 * HOUR_MS, true, "started 14:00")];
    let digest = day_digest(&entries, "2026-12-31").expect("digest");
    assert_eq!(
        digest.longest_gap_ms, 0,
        "the span before the soak started is not a gap"
    );
    assert_eq!(digest.first_ms, Some(d + 14 * HOUR_MS));
}

#[test]
fn digest_rejects_a_malformed_day() {
    let digest = day_digest(&[], "2027-1-1");
    assert!(
        digest.is_err(),
        "non-padded dates must be rejected, not guessed"
    );
}

// ---------- utc_day ----------

#[test]
fn utc_day_maps_known_boundaries() {
    assert_eq!(utc_day(0), "1970-01-01");
    assert_eq!(utc_day(DAY_2024_02_29_MS), "2024-02-29", "leap day");
    assert_eq!(utc_day(DAY_2026_12_31_MS), "2026-12-31", "year-end day");
    assert_eq!(
        utc_day(DAY_2027_01_01_MS),
        "2027-01-01",
        "new year rollover"
    );
    assert_eq!(
        utc_day(DAY_2027_01_02_MS - 1),
        "2027-01-01",
        "last ms of the day"
    );
    assert_eq!(
        utc_day(DAY_2027_01_02_MS),
        "2027-01-02",
        "first ms of the next day"
    );
}

// ---------- soak summary ----------

#[test]
fn summary_counts_drills_health_and_incidents() {
    let d = DAY_2026_12_31_MS;
    let entries = [
        health(d, true, "ok"),
        health(d + HOUR_MS, false, "down"),
        health(d + 2 * HOUR_MS, false, "still down"),
        health(d + 3 * HOUR_MS, true, "back"),
        drill(
            DrillKind::Rotation,
            d + 4 * HOUR_MS,
            d + 4 * HOUR_MS + 60_000,
            true,
        ),
        drill(
            DrillKind::Rotation,
            d + 5 * HOUR_MS,
            d + 5 * HOUR_MS + 60_000,
            false,
        ),
        drill(
            DrillKind::HaltRecovery,
            d + 6 * HOUR_MS,
            d + 6 * HOUR_MS + 300_000,
            true,
        ),
        health(d + 7 * HOUR_MS, false, "down again"),
    ];
    let summary = soak_summary(&entries);
    assert_eq!(summary.rotation_drills_ok, 1);
    assert_eq!(summary.rotation_drills_failed, 1);
    assert_eq!(summary.halt_drills_ok, 1);
    assert_eq!(summary.halt_drills_failed, 0);
    assert_eq!(summary.passes, 2);
    assert_eq!(summary.failures, 3);
    assert_eq!(summary.incidents_total, 2);
    assert_eq!(summary.incidents_recovered, 1);
    assert_eq!(
        summary.open_incidents, 1,
        "the trailing failure is the exit gate"
    );
    assert_eq!(summary.first_ms, Some(d));
    assert_eq!(summary.last_ms, Some(d + 7 * HOUR_MS));

    let rendered = summary.render();
    assert!(
        rendered.contains("incidents: 2 total, 1 recovered, 1 open"),
        "{rendered}"
    );
    assert!(
        rendered.contains("span: 2026-12-31 .. 2026-12-31"),
        "{rendered}"
    );
}

#[test]
fn summary_of_an_empty_journal_renders_empty() {
    let summary = soak_summary(&[]);
    assert_eq!(
        summary.open_incidents, 0,
        "an empty soak has no open incidents"
    );
    assert!(summary.render().contains("empty journal"));
}
