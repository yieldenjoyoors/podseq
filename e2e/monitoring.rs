//! Prometheus client for the monitoring leg of the full-stack e2e.
//!
//! The committed alert ruleset (`docker/prometheus-rules.yml`) is otherwise
//! only syntax-checked in CI (`promtool check rules`); this leg exercises it
//! against the live stack. The harness brings up the compose `monitoring`
//! service scraping the sequencer and the drill's full node, and the leg
//! asserts the rules load and evaluate, the scrape targets come up, and the
//! two alerts the halt drill makes true — `PodseqTargetDown` (sequencer
//! stopped) and `PodseqForceInclusionHalt` (the full node's deadline verdict
//! at 2) — actually reach `pending` in Prometheus.
//!
//! The pure halves (response parsing, verdicts) are separated from the HTTP
//! calls so the unit tests cover them without Docker.

use std::collections::BTreeSet;
use std::time::Duration;

use anyhow::{bail, Context, Result};

/// An `/api/v1/rules` entry, flattened to what the leg asserts on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleHealth {
    pub group: String,
    pub name: String,
    pub health: String,
    pub last_error: String,
}

/// Flattens an `/api/v1/rules` response into `(group, name, health, lastError)`
/// rows. Rules with missing fields are skipped: the response is trusted to be
/// Prometheus-shaped, and a rule Prometheus could not parse appears with
/// `health: "err"` and a non-empty `lastError`, which the verdict catches.
#[must_use]
pub fn parse_rules(v: &serde_json::Value) -> Vec<RuleHealth> {
    let mut rules = Vec::new();
    let Some(groups) = v["data"]["groups"].as_array() else {
        return rules;
    };
    for group in groups {
        let group_name = group["name"].as_str().unwrap_or_default().to_owned();
        let Some(entries) = group["rules"].as_array() else {
            continue;
        };
        for rule in entries {
            rules.push(RuleHealth {
                group: group_name.clone(),
                name: rule["name"].as_str().unwrap_or_default().to_owned(),
                health: rule["health"].as_str().unwrap_or_default().to_owned(),
                last_error: rule["lastError"].as_str().unwrap_or_default().to_owned(),
            });
        }
    }
    rules
}

/// `Ok(rule count)` when every rule evaluates clean; `Err` names the first
/// sick rule and its parse/evaluation error.
pub fn rules_verdict(rules: &[RuleHealth]) -> Result<usize, String> {
    if rules.is_empty() {
        return Err("no rules loaded — the rules file did not mount or did not parse".to_owned());
    }
    for r in rules {
        if r.health != "ok" {
            return Err(format!(
                "rule {}/{} is {}: {}",
                r.group, r.name, r.health, r.last_error
            ));
        }
    }
    Ok(rules.len())
}

/// `(instance, health)` pairs from an `/api/v1/targets` response.
#[must_use]
pub fn parse_targets(v: &serde_json::Value) -> Vec<(String, String)> {
    let Some(targets) = v["data"]["activeTargets"].as_array() else {
        return Vec::new();
    };
    targets
        .iter()
        .map(|t| {
            (
                t["labels"]["instance"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned(),
                t["health"].as_str().unwrap_or_default().to_owned(),
            )
        })
        .collect()
}

/// `Ok(())` when every expected instance is present with `health == "up"`;
/// `Err` lists what is missing or not up.
pub fn targets_verdict(targets: &[(String, String)], expected: &[&str]) -> Result<(), String> {
    let mut problems = Vec::new();
    for want in expected {
        match targets.iter().find(|(instance, _)| instance == want) {
            None => problems.push(format!("{want}: absent")),
            Some((_, health)) if health != "up" => {
                problems.push(format!("{want}: health {health}"))
            }
            Some(_) => {}
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems.join(", "))
    }
}

/// `(alertname, alertstate)` pairs from an `ALERTS{...}` instant query.
#[must_use]
pub fn parse_alerts(v: &serde_json::Value) -> Vec<(String, String)> {
    let Some(results) = v["data"]["result"].as_array() else {
        return Vec::new();
    };
    results
        .iter()
        .map(|r| {
            (
                r["metric"]["alertname"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned(),
                r["metric"]["alertstate"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned(),
            )
        })
        .collect()
}

/// `(instance, value)` pairs from a vector-result instant query. The instance
/// label carries which scrape target produced the sample.
#[must_use]
pub fn parse_vector(v: &serde_json::Value) -> Vec<(String, f64)> {
    let Some(results) = v["data"]["result"].as_array() else {
        return Vec::new();
    };
    results
        .iter()
        .filter_map(|r| {
            let instance = r["metric"]["instance"]
                .as_str()
                .unwrap_or_default()
                .to_owned();
            let value = r["value"][1].as_str()?.parse::<f64>().ok()?;
            Some((instance, value))
        })
        .collect()
}

/// What the alert watcher accumulated over its budget.
#[derive(Debug, Default)]
pub struct AlertWatch {
    seen: BTreeSet<(String, String)>,
}

impl AlertWatch {
    /// True when `alertname` was observed in `pending` or `firing` state at
    /// least once during the watch.
    #[must_use]
    pub fn saw(&self, alertname: &str) -> bool {
        self.seen.iter().any(|(name, _)| name == alertname)
    }

    /// Every `(alertname, alertstate)` pair observed, for the evidence file.
    #[must_use]
    pub fn seen(&self) -> &BTreeSet<(String, String)> {
        &self.seen
    }

    /// One-line journal form of [`Self::seen`].
    #[must_use]
    pub fn summary(&self) -> String {
        if self.seen.is_empty() {
            return "no podseq alerts observed".to_owned();
        }
        let pairs: Vec<String> = self
            .seen
            .iter()
            .map(|(name, state)| format!("{name}={state}"))
            .collect();
        pairs.join(", ")
    }
}

/// Thin client over the Prometheus HTTP API v1 for the harness's instance.
pub struct Monitor {
    http: reqwest::Client,
    base: String,
}

impl Monitor {
    /// Points the client at the host-published Prometheus port.
    pub fn new(base: String) -> Result<Self> {
        Ok(Self {
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(10))
                .build()
                .context("building the prometheus client")?,
            base: base.trim_end_matches('/').to_owned(),
        })
    }

    async fn get_json(&self, path: &str, query: &[(&str, &str)]) -> Result<serde_json::Value> {
        let text = self
            .http
            .get(format!("{}{path}", self.base))
            .query(query)
            .send()
            .await
            .with_context(|| format!("GET {path}"))?
            .error_for_status()
            .with_context(|| format!("GET {path} status"))?
            .text()
            .await
            .with_context(|| format!("reading the {path} body"))?;
        serde_json::from_str(&text).with_context(|| format!("parsing the {path} response"))
    }

    /// Polls `/-/ready` until Prometheus answers, so rule and query asserts
    /// never run against a still-starting instance.
    pub async fn wait_ready(&self, timeout: Duration) -> Result<()> {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            match self.http.get(format!("{}/-/ready", self.base)).send().await {
                Ok(resp) if resp.status().is_success() => return Ok(()),
                _ => {}
            }
            if std::time::Instant::now() >= deadline {
                bail!("prometheus never became ready at {}", self.base);
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }

    /// Current rule health snapshot.
    pub async fn rules(&self) -> Result<Vec<RuleHealth>> {
        Ok(parse_rules(&self.get_json("/api/v1/rules", &[]).await?))
    }

    /// Polls until every loaded rule evaluates clean; returns the rule count.
    pub async fn wait_rules_healthy(&self, timeout: Duration) -> Result<usize> {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            let rules = self.rules().await?;
            match rules_verdict(&rules) {
                Ok(count) => return Ok(count),
                Err(problem) => {
                    if std::time::Instant::now() >= deadline {
                        bail!("alert rules never became healthy: {problem}");
                    }
                }
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }

    /// Current `(instance, health)` snapshot.
    pub async fn targets(&self) -> Result<Vec<(String, String)>> {
        Ok(parse_targets(&self.get_json("/api/v1/targets", &[]).await?))
    }

    /// Polls until every expected instance is scraped `up`.
    pub async fn wait_targets_up(&self, expected: &[&str], timeout: Duration) -> Result<()> {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            let targets = self.targets().await?;
            match targets_verdict(&targets, expected) {
                Ok(()) => return Ok(()),
                Err(problem) => {
                    if std::time::Instant::now() >= deadline {
                        bail!("targets never all came up: {problem}");
                    }
                }
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }

    /// `ALERTS{...}` instant query: every active alert with its state.
    pub async fn alerts(&self) -> Result<Vec<(String, String)>> {
        Ok(parse_alerts(&self.query("ALERTS").await?))
    }

    /// Instant PromQL query, returning the raw vector response.
    pub async fn query(&self, expr: &str) -> Result<serde_json::Value> {
        self.get_json("/api/v1/query", &[("query", expr)]).await
    }
}

/// Watches `ALERTS` for `watch_budget`, polling every `poll_every`, while the
/// caller drives the drill concurrently (tokio::join). Transport errors are
/// logged and skipped — Prometheus restarting mid-drill must not fail the leg
/// — and the watcher never panics: it always returns what it saw, and the
/// assertions run in the test after both futures resolve.
pub async fn watch_alerts(
    monitor: &Monitor,
    watch_budget: Duration,
    poll_every: Duration,
) -> AlertWatch {
    let deadline = std::time::Instant::now() + watch_budget;
    let mut watch = AlertWatch::default();
    loop {
        match monitor.alerts().await {
            Ok(alerts) => {
                for pair in alerts {
                    watch.seen.insert(pair);
                }
            }
            Err(e) => eprintln!("e2e: alerts query failed (retrying): {e:#}"),
        }
        if std::time::Instant::now() >= deadline {
            return watch;
        }
        tokio::time::sleep(poll_every).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn rules_response(health: &str, last_error: &str) -> serde_json::Value {
        json!({
            "status": "success",
            "data": {"groups": [
                {"name": "podseq-full-node", "rules": [
                    {"name": "PodseqTargetDown", "health": health, "lastError": last_error},
                    {"name": "PodseqForceInclusionHalt", "health": "ok", "lastError": ""}
                ]},
                {"name": "podseq-sequencer", "rules": [
                    {"name": "PodseqDaPublishErrors", "health": "ok", "lastError": ""}
                ]}
            ]}
        })
    }

    #[test]
    fn rules_verdict_counts_when_all_healthy() {
        let rules = parse_rules(&rules_response("ok", ""));
        assert_eq!(rules.len(), 3);
        assert_eq!(rules_verdict(&rules).ok(), Some(3));
        // The flattening keeps the group, so a sick rule names where to look.
        assert_eq!(rules[0].group, "podseq-full-node");
        assert_eq!(rules[0].name, "PodseqTargetDown");
    }

    #[test]
    fn rules_verdict_names_the_sick_rule() {
        let rules = parse_rules(&rules_response(
            "err",
            "invalid parameter \"expr\": parse error",
        ));
        let err = rules_verdict(&rules).unwrap_err();
        assert!(err.contains("PodseqTargetDown"), "{err}");
        assert!(err.contains("parse error"), "{err}");
    }

    #[test]
    fn rules_verdict_rejects_an_empty_ruleset() {
        let err = rules_verdict(&parse_rules(
            &json!({"status": "success", "data": {"groups": []}}),
        ))
        .unwrap_err();
        assert!(err.contains("no rules loaded"), "{err}");
    }

    fn targets_response(states: &[(&str, &str)]) -> serde_json::Value {
        let targets: Vec<_> = states
            .iter()
            .map(|(instance, health)| {
                json!({
                    "labels": {"instance": instance, "job": "podseq"},
                    "health": health,
                    "lastError": ""
                })
            })
            .collect();
        json!({"status": "success", "data": {"activeTargets": targets}})
    }

    #[test]
    fn targets_verdict_passes_when_every_instance_is_up() {
        let targets = parse_targets(&targets_response(&[
            ("podseq:9090", "up"),
            ("podseq-full:9464", "up"),
        ]));
        assert_eq!(targets.len(), 2);
        targets_verdict(&targets, &["podseq:9090", "podseq-full:9464"]).unwrap();
    }

    #[test]
    fn targets_verdict_names_down_and_missing_instances() {
        let targets = parse_targets(&targets_response(&[("podseq:9090", "down")]));
        let err = targets_verdict(&targets, &["podseq:9090", "podseq-full:9464"]).unwrap_err();
        assert!(err.contains("podseq:9090: health down"), "{err}");
        assert!(err.contains("podseq-full:9464: absent"), "{err}");
    }

    #[test]
    fn alerts_parse_extracts_name_and_state() {
        let v = json!({
            "status": "success",
            "data": {"resultType": "vector", "result": [
                {"metric": {"alertname": "PodseqTargetDown", "alertstate": "pending",
                            "instance": "podseq:9090", "job": "podseq"},
                 "value": [1700000000.0, "1"]},
                {"metric": {"alertname": "PodseqForceInclusionHalt", "alertstate": "firing",
                            "instance": "podseq-full:9464"},
                 "value": [1700000000.0, "1"]}
            ]}
        });
        let alerts = parse_alerts(&v);
        assert_eq!(
            alerts,
            vec![
                ("PodseqTargetDown".to_owned(), "pending".to_owned()),
                ("PodseqForceInclusionHalt".to_owned(), "firing".to_owned()),
            ]
        );
    }

    #[test]
    fn alerts_parse_survives_an_empty_result() {
        let v = json!({"status": "success", "data": {"resultType": "vector", "result": []}});
        assert!(parse_alerts(&v).is_empty());
    }

    #[test]
    fn vector_parse_reads_string_sample_values() {
        let v = json!({
            "status": "success",
            "data": {"resultType": "vector", "result": [
                {"metric": {"instance": "podseq-full:9464", "__name__": "podseq_deadline_status"},
                 "value": [1700000000.0, "2"]}
            ]}
        });
        assert_eq!(parse_vector(&v), vec![("podseq-full:9464".to_owned(), 2.0)]);
        // A sample whose value is not a number-shaped string is skipped, not
        // defaulted: the halt-observation assert must never fire on nothing.
        let stale = json!({
            "status": "success",
            "data": {"resultType": "vector", "result": [
                {"metric": {"instance": "podseq-full:9464"}, "value": [1700000000.0, ""]}
            ]}
        });
        assert!(parse_vector(&stale).is_empty());
    }

    #[test]
    fn alert_watch_reports_what_it_saw() {
        let mut watch = AlertWatch::default();
        watch
            .seen
            .insert(("PodseqTargetDown".to_owned(), "pending".to_owned()));
        assert!(watch.saw("PodseqTargetDown"));
        assert!(!watch.saw("PodseqForceInclusionHalt"));
        assert!(watch.summary().contains("PodseqTargetDown=pending"));
        assert_eq!(AlertWatch::default().summary(), "no podseq alerts observed");
    }
}
