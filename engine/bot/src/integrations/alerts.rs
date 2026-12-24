//! Alerts from other monitoring products become incidents on the status site and pages for the person on call.
use super::providers::{PROVIDER_KINDS, field, provider_alerts, to_iso};
use crate::{
    api::records::{RecordService, Write},
    prelude::*,
    response::oncall::OnCall,
};

const OWN_KINDS: [&str; 6] = ["alertmanager", "grafana", "pagerduty", "google-cloud", "datadog", "generic"];
/// A list of `{ key, ok, title, date }`. See `provider_alerts` for the form with `subject`.
pub fn normalize_alerts(kind: &str, payload: &V) -> Result<V> {
    need!(payload.is_object(), "Expected provider JSON.");
    if PROVIDER_KINDS.contains(&kind) {
        return provider_alerts(kind, payload);
    }
    match kind {
        "alertmanager" | "grafana" => {
            need!(payload.get("alerts").is_arr(), "Expected an alerts array.");
            let out = V::arr();
            for alert in payload.get("alerts").list() {
                let state = field(&alert, "status")?;
                if !matches!(state.s(), "firing" | "resolved") {
                    continue;
                }
                let (labels, start) = (alert.get("labels"), alert.get("startsAt"));
                let rule = alert.get("fingerprint").or_else(|| if labels.is_undefined() { "undefined".into() } else { labels.json().into() });
                out.push(obj! {
                    // startsAt distinguishes separate outage cycles of the same rule.
                    "key": format!("{rule}:{start}"), "ok": state == "resolved",
                    "title": alert.dig("annotations.summary").or(alert.dig("annotations.description")).or(labels.get("alertname")).or("Monitoring alert"), "date": start
                });
            }
            Ok(out)
        }
        "pagerduty" => {
            let event = payload.get("event");
            let state = event.get("event_type");
            if !matches!(state.s(), "incident.triggered" | "incident.resolved") {
                return Ok(V::arr());
            }
            Ok(arr![obj! { "key": event.dig("data.id").text_or_empty(), "ok": state == "incident.resolved", "title": event.dig("data.title").or("PagerDuty incident"), "date": event.dig("data.created_at") }])
        }
        "google-cloud" => {
            let incident = payload.get("incident");
            if incident.falsy() {
                return Ok(V::arr());
            }
            need!(matches!(incident.get("state").s(), "open" | "closed"), "Unknown Google Cloud incident state.");
            Ok(arr![obj! {
                "key": incident.get("incident_id").text_or_empty(), "ok": incident.get("state") == "closed", "title": incident.get("summary").or("Google Cloud incident"),
                "date": to_iso(incident.get("started_at").num() * 1000.0)?
            }])
        }
        "datadog" => {
            // Use the explicit template in docs/integrations-v7.md, not a guessed provider default.
            let state = payload.get("transition");
            if !matches!(state.s(), "Triggered" | "Re-Triggered" | "Recovered") {
                return Ok(V::arr());
            }
            Ok(arr![obj! { "key": payload.get("cycle").text_or_empty(), "ok": state == "Recovered", "title": payload.get("title").or("Datadog incident") }])
        }
        _ => {
            need!(kind == "generic", "Unknown integration kind.");
            need!(payload.get("ok").is_bool(), "Supply a boolean ok.");
            Ok(arr![obj! { "key": payload.get("id"), "ok": payload.get("ok"), "title": payload.get("title").or("Monitoring alert"), "date": payload.get("date") }])
        }
    }
}
fn time(value: &V) -> f64 {
    date::parse(&value.text())
}

pub struct AlertReceiver {
    records: Rc<RecordService>,
    oncall: Rc<OnCall>,
    bindings: V,
}
impl AlertReceiver {
    pub fn new(records: Rc<RecordService>, oncall: Rc<OnCall>, bindings: V) -> Result<AlertReceiver> {
        let ids = bindings.list().iter().map(|one| field(one, "id")).collect::<Result<V>>()?;
        need!(bindings.is_arr() && ids.unique().len() == bindings.len(), "Integration ids must be unique.");
        for one in bindings.list() {
            let (kind, component) = (one.get("kind"), one.get("component"));
            need!(
                re!(r"^[a-z0-9-]{1,35}$").test(one.get("id").text())
                    && kind.as_str().is_some_and(|kind| OWN_KINDS.contains(&kind) || PROVIDER_KINDS.contains(&kind))
                    && component.as_str().is_some_and(|name| !text::trim(name).is_empty() && text::len(name) <= 200)
                    && matches!(one.get("severity").or("disrupted").s(), "notice" | "disrupted" | "down"),
                "Configure an integration id, supported kind, component and severity."
            );
        }
        Ok(AlertReceiver { records, oncall, bindings })
    }
    /// Whether an incident of this integration is not published yet.
    fn waiting(&self, id: &str) -> bool {
        self.records.store.get("pending").dig("result.record.id").s().starts_with(&format!("alert-{id}-"))
    }
    /// `digest` is the hash of the request body.
    pub async fn receive(&self, id: &str, payload: &V, digest: &str) -> Result<V> {
        let binding = self.bindings.find(|one| one.get("id") == id);
        need!(binding.truthy(), "Integration not found.", 404);
        let kind = binding.get("kind");
        let alerts = normalize_alerts(kind.s(), payload)?;
        need!(alerts.len() <= 100, "Send at most 100 alerts per request.");
        // A recovery needs its incident. When that incident is not published yet, publish it first.
        if self.waiting(id) {
            self.records.retry().await;
            need!(!self.waiting(id) || !alerts.some(|alert| alert.get("ok").truthy()), "The status site cannot be reached now. Send this alert again.", 503);
        }
        let results = V::arr();
        for (index, alert) in alerts.list().into_iter().enumerate() {
            let ok = alert.get("ok").truthy();
            let (mut source, mut correlated) = (V::Undefined, V::Undefined);
            let subject = alert.get("subject");
            if !subject.is_undefined() {
                need!((1..=300).contains(&subject.len()) && subject.is_str(), "Provider event requires a monitor/check id.");
                let latest = |record: &V| time(&record.dig("privateSource.latestAt"));
                let same = self.records.list().filter(|record| record.dig("privateSource.binding") == id && record.dig("privateSource.subject") == subject);
                correlated = same.sort_by(|a, b| latest(b).partial_cmp(&latest(a)).unwrap_or(std::cmp::Ordering::Equal)).idx(0);
                let at = time(&alert.get("eventAt"));
                let completed = correlated.get("state") == "completed";
                if correlated.truthy() && (at < latest(&correlated) || completed && at <= latest(&correlated)) {
                    results.push(obj! { "id": correlated.get("id"), "ignored": true });
                    continue;
                }
                if ok && (correlated.falsy() || completed) {
                    results.push(obj! { "ignored": true });
                    continue;
                }
                if completed {
                    correlated = V::Undefined;
                }
                let cycle = correlated.dig("privateSource.cycle").or_else(|| format!("{subject}:{}", alert.get("eventAt")).into());
                alert.set("key", &cycle);
                alert.set("date", correlated.get("date").or(alert.get("eventAt")));
                source = obj! { "binding": id, "subject": subject, "cycle": cycle, "latestAt": alert.get("eventAt") };
            }
            let key = alert.get("key");
            need!(key.is_str() && (1..=2000).contains(&key.len()), "Alert needs a stable outage-cycle id.");
            need!(!matches!(kind.s(), "grafana" | "alertmanager") || time(&alert.get("date")).is_finite(), "Alert needs startsAt.");
            let record_id = format!("alert-{id}-{}", &crypto::sha256_hex(key.s())[..32]);
            let previous = correlated.or_else(|| self.records.list().find(|record| record.get("id") == record_id));
            if ok && previous.falsy() || previous.get("state") == "completed" {
                if ok && previous.truthy() && !self.records.dry_run {
                    self.oncall.result(&obj! { "id": &record_id, "site": obj! { "name": binding.get("component") } }, &obj! { "ok": true }).await?;
                }
                results.push(obj! { "id": record_id, "ignored": true });
                continue;
            }
            // A status site that cannot be reached must not keep the page from the person on call.
            let page = async |result: &V| -> Result<()> {
                if self.records.dry_run {
                    return Ok(());
                }
                let site = obj! { "name": binding.get("component"), "severity": binding.get("severity") };
                self.oncall.result(&obj! { "id": &record_id, "site": site }, &obj! { "ok": ok, ..result.truthy().then(|| obj! { "publications": arr![result.get("record")] }) }).await
            };
            let input = obj! {
                "id": &record_id, "recordType": "incident", "title": text::cut(&alert.get("title").text(), 300),
                "affected": arr![binding.get("component")], "severity": binding.get("severity").or("disrupted"), "state": if ok { "completed" } else { "active" },
                ..(previous.falsy() && alert.get("date").truthy()).then(|| obj! { "date": alert.get("date") })
            };
            let options = Write { id: previous.get("id"), expected_revision: previous.get("revision"), request_key: format!("alert:{id}:{digest}:{index}").into(), fingerprint: digest.into(), private_source: source, ..Write::default() };
            let result = match self.records.write(&input, options).await {
                Ok(result) => result,
                Err(error) => {
                    page(&V::Undefined).await?;
                    return Err(error);
                }
            };
            page(&result).await?;
            results.push(obj! { "id": record_id, "state": result.dig("record.state"), "dryRun": result.get("dryRun"), "replayed": result.get("replayed").truthy() });
        }
        Ok(obj! { "accepted": true, "results": results })
    }
}
