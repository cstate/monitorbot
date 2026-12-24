//! Work on a service. While it lasts, a failed check wakes nobody and counts for nothing. It ends with the work, or at its limit.
use super::{definition::need, *};

impl Engine {
    pub fn quiet_times(&self) -> Vec<Value> {
        let all: Vec<Value> = self.store.meta("quiet").ok().flatten().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default();
        all.into_iter().filter(|q| q["until"].as_i64().unwrap_or(0) > now_ms()).collect()
    }
    fn keep_quiet_times(&self, all: &[Value]) -> Result<(), Refusal> { Ok(self.store.set_meta("quiet", &json!(all).to_string())?) }
    /// The work that a monitor is part of now, in a few words.
    pub(super) fn work_on(&self, id: &str) -> Option<String> {
        let (name, space) = { let states = self.states(); let s = states.get(id)?; (s.site["name"].clone(), s.site["space"].clone()) };
        if let Some(q) = self.quiet_times().into_iter().find(|q| q["monitors"].as_array().is_none_or(|m| m.is_empty() || m.iter().any(|m| m == id))) {
            return Some(q["reason"].as_str().filter(|r| !r.is_empty()).unwrap_or("work on it").to_owned());
        }
        let now = now_ms();
        let at = |r: &Value, k: &str| r[k].as_str().and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok()).map(|t| t.timestamp_millis());
        self.store.all(Table::Records).ok()?.into_iter()
            .find(|r| r["kind"] == "maintenance" && r["space"] == space && r["affected"].as_array().is_some_and(|a| a.contains(&name)) && at(r, "scheduledStart").is_some_and(|t| t <= now) && at(r, "scheduledEnd").is_some_and(|t| now < t)
                // Work that ended early is over.
                && at(r, "resolvedAt").is_none_or(|t| Some(t) < at(r, "scheduledStart")))
            .map(|r| r["title"].as_str().unwrap_or("planned work").to_owned())
    }
    /// Whether a person may see each monitor of a quiet time.
    pub fn sees_quiet(&self, q: &Value, sees: &dyn Fn(&Value) -> bool) -> bool { let states = self.states(); q["monitors"].as_array().into_iter().flatten().filter_map(|m| states.get(m.as_str()?)).all(|s| sees(&s.site)) }
    pub fn be_quiet(&self, input: &Value, sees: &dyn Fn(&Value) -> bool) -> Result<Value, Refusal> {
        let minutes = if input["minutes"].is_null() { 30.0 } else { input["minutes"].as_f64().unwrap_or(0.0) };
        need!((1.0..=1440.0).contains(&minutes), "A quiet time is 1 to 1440 minutes.");
        let sites: Vec<Value> = self.states().values().map(|s| s.site.clone()).filter(|s| sees(s)).collect();
        let mut ids = vec![];
        for name in input["monitors"].as_array().into_iter().flatten() {
            let wanted = name.as_str().unwrap_or("").to_lowercase();
            let mut found: Vec<&Value> = sites.iter().filter(|s| s["id"] == wanted.as_str() || s["name"].as_str().unwrap_or("").to_lowercase() == wanted).collect();
            // "shop" also means everything in the project shop.
            if found.is_empty() { found = sites.iter().filter(|s| s["project"].as_str().is_some_and(|p| p.to_lowercase() == wanted)).collect(); }
            if found.is_empty() { return Err(Refusal(404, format!("There is no monitor or project \"{wanted}\"."))); }
            ids.extend(found.into_iter().map(|s| s["id"].clone()));
        }
        if ids.is_empty() { ids = sites.iter().map(|s| s["id"].clone()).collect(); }
        need!(!ids.is_empty(), "There are no monitors.");
        let one = json!({ "id": crate::random_token(8), "monitors": ids, "until": now_ms() + (minutes * 60_000.0) as i64, "reason": input["reason"].as_str().unwrap_or("").chars().take(200).collect::<String>(), "createdAt": now_ms() });
        let mut all = self.quiet_times(); all.push(one.clone()); self.keep_quiet_times(&all)?;
        Ok(one)
    }
    /// Ends it and checks each monitor now. Answers the names of those that are still down.
    pub async fn end_quiet(self: &Arc<Self>, id: &str) -> Result<Value, Refusal> {
        let (mine, rest): (Vec<Value>, Vec<Value>) = self.quiet_times().into_iter().partition(|q| q["id"] == id);
        let Some(one) = mine.into_iter().next() else { return Err(Refusal(404, "This quiet time is over already.".into())) };
        self.keep_quiet_times(&rest)?;
        let work = one["monitors"].as_array().cloned().unwrap_or_default().into_iter().filter_map(|m| m.as_str().map(str::to_owned)).map(|m| {
            let engine = self.clone();
            tokio::spawn(async move {
                let _slot = engine.slots.clone().acquire_owned().await;
                if engine.states().get(&m).is_none_or(|s| s.paused) { return None; }
                let sample = engine.check(&m).await?;
                (!sample.ok).then(|| engine.states().get(&m).map(|s| s.site["name"].clone())).flatten()
            })
        }).collect::<Vec<_>>();
        let mut down = vec![];
        for w in work { if let Ok(Some(name)) = w.await { down.push(name); } }
        Ok(json!({ "id": id, "stillDown": down }))
    }
}
