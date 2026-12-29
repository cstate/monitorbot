use std::{collections::HashMap, rc::Weak};

use super::{service::SecurityService, store::SecurityStore, util::sha};
use crate::prelude::*;

/// A finding is quiet in three ways. Dismissed: for good. Snoozed with an end: until that moment, also when the problem goes away and comes back.
/// Snoozed without an end: until the problem is fixed, so the next time is news again.
fn reopen(finding: &V, quiet: bool, note: V) -> bool {
    finding.assign(&if quiet { obj! { "state": "snoozed" } } else { obj! { "state": "open", "snoozed_until": V::Null, "state_reason": V::Null, "state_by": V::Null } });
    finding.get("events").push(obj! { "at": now_iso(), "kind": "reopened", "by": "scan", "note": note });
    !quiet
}
/// A fixed finding is found again. Returns whether that is news.
pub fn found_again(finding: &V) -> bool {
    let until = finding.get("snoozed_until");
    let quiet = until.truthy() && date::time_of(&until) > js::now();
    reopen(finding, quiet, if quiet { v("Still snoozed") } else { V::Null })
}
/// Opens a finding when its snooze is over. Returns whether it did.
pub fn wake(finding: &V, now: f64) -> bool {
    let until = finding.get("snoozed_until");
    finding.get("state") == "snoozed" && until.truthy() && date::time_of(&until) <= now && reopen(finding, false, v("Snooze ended"))
}

/// The findings of each asset and each finding by its id, so a list of servers or hosts does not read all findings for each row.
struct Index {
    data: V,
    refs: HashMap<String, Vec<V>>,
    ids: HashMap<String, V>,
}
impl Index {
    fn new(data: V) -> Index {
        let mut index = Index { refs: HashMap::new(), ids: HashMap::new(), data };
        for finding in index.data.values() {
            index.enter(&finding);
        }
        index
    }
    fn enter(&mut self, finding: &V) {
        let own = self.refs.entry(finding.get("repo_id").text()).or_default();
        if !own.contains(finding) {
            own.push(finding.clone());
        }
        self.ids.entry(finding.get("id").text()).or_insert_with(|| finding.clone());
    }
}

/// Findings that are not in a repository: a server, a host on the internet or a supplier. They have the shape of every other finding.
pub struct Assets {
    service: Weak<SecurityService>,
    store: Rc<SecurityStore>,
    indexed: RefCell<Option<Index>>,
}
impl Assets {
    pub fn new(service: &Weak<SecurityService>, store: Rc<SecurityStore>) -> Result<Assets> {
        Ok(Assets { service: service.clone(), store, indexed: RefCell::new(None) })
    }
    fn s(&self) -> Rc<SecurityService> {
        self.service.upgrade().expect("the security service is there")
    }
    pub fn data(&self) -> V {
        self.store.main.get("asset_findings")
    }
    /// Only this type adds and removes findings, so `add` and `forget` keep the index right.
    fn index<T>(&self, work: impl FnOnce(&mut Index) -> T) -> T {
        let (data, mut indexed) = (self.data(), self.indexed.borrow_mut());
        if indexed.as_ref().is_some_and(|index| index.data != data) {
            *indexed = None;
        }
        work(indexed.get_or_insert_with(|| Index::new(data)))
    }
    pub fn add(&self, finding: &V) {
        self.index(|index| {
            index.data.set(finding.get("fingerprint").text(), finding);
            index.enter(finding);
        });
    }
    pub fn forget(&self, finding: &V) {
        self.index(|index| {
            let (id, of) = (finding.get("id").text(), finding.get("repo_id").text());
            index.data.delete(&finding.get("fingerprint").text());
            if let Some(own) = index.refs.get_mut(&of) {
                own.retain(|other| other != finding);
                if own.is_empty() {
                    index.refs.remove(&of);
                }
            }
            if index.ids.get(&id) == Some(finding) {
                index.ids.remove(&id);
            }
        });
    }
    pub fn all(&self, ref_: &V) -> V {
        if ref_.truthy() { V::from_list(self.index(|index| index.refs.get(&ref_.text()).cloned().unwrap_or_default())) } else { V::from_list(self.data().values()) }
    }
    /// The key of an asset.
    pub fn reference(kind: &str, id: &str) -> String {
        format!("{kind}:{id}")
    }

    /// Bring the findings of one asset up to date. input: `{ type, id, name, kind }`, entries: `[{ rule, key, severity, title, detail, fix, exploited, package, advisories }]`.
    /// `rules` lists what this check covered: an open finding with one of these rules that is missing now is fixed.
    pub fn reconcile(&self, input: &V, rules: &V, entries: &V) -> Result<V> {
        let (at, data, asset) = (now_iso(), self.data(), V::from(Assets::reference(&input.get("type").text(), &input.get("id").text())));
        let (opened, fixed, mut seen, mut order) = (V::arr(), V::arr(), std::collections::HashSet::new(), Vec::new());
        let event = |kind: &str| obj! { "at": &*at, "kind": kind, "by": "scan", "note": V::Null };
        for entry in entries.list() {
            let fingerprint = sha(&[asset.s(), &entry.get("rule").text_or_nullish(), &entry.get("key").text_or_nullish()]);
            if seen.insert(fingerprint.clone()) {
                order.push(fingerprint.clone());
            }
            let shown = obj! {
                "key": text::cut(&entry.get("key").text(), 200), "severity": entry.get("severity"), "title": text::cut(entry.get("title").s(), 200), "detail": entry.get("detail").or(V::Null), "fix": entry.get("fix").or(V::Null),
                "exploited": entry.get("exploited").truthy(), "package": entry.get("package").or(V::Null), "advisories": entry.get("advisories").or_else(V::arr).slice(0, Some(50)), "last_seen": &*at
            };
            let known = data.get(&fingerprint);
            if known.falsy() {
                let finding = obj! {
                    "id": format!("fnd-{}", &fingerprint[..12]), "repo_id": &asset, "asset": obj! { "type": input.get("type"), "id": input.get("id"), "name": input.get("name") }, "fingerprint": fingerprint, "kind": input.get("kind"), "rule": entry.get("rule"),
                    "verdict": entry.get("verdict").or("confirmed"), "state": "open", "state_reason": V::Null, "state_by": V::Null, "snoozed_until": V::Null, "file": V::Null, "first_seen": &*at, "first_scan_id": V::Null, "events": arr![event("opened")], ..shown
                };
                self.add(&finding);
                opened.push(finding);
                continue;
            }
            // An open finding that becomes urgent is news again, such as a backdoor in a package that already had a small bug.
            let worse = (shown.get("exploited").truthy() && known.get("exploited").falsy()) || (shown.get("severity") == "critical" && known.get("severity") != "critical");
            known.assign(&shown);
            if known.get("state") == "fixed" {
                if found_again(&known) {
                    opened.push(known);
                }
            } else if worse && known.get("state") == "open" {
                opened.push(known);
            }
        }
        for finding in self.all(&asset).list() {
            if !seen.contains(finding.get("fingerprint").s()) && rules.includes(finding.get("rule")) && ["open", "snoozed"].contains(&finding.get("state").s()) {
                finding.set("state", "fixed");
                finding.get("events").push(event("fixed"));
                fixed.push(finding);
            }
        }
        self.prune();
        Ok(obj! { "opened": opened, "fixed": fixed, "now": order.iter().map(|fingerprint| data.get(fingerprint)).filter(V::truthy).collect::<V>() })
    }
    pub fn find(&self, id: &V) -> V {
        self.index(|index| index.ids.get(&id.text()).cloned()).unwrap_or(V::Null)
    }
    pub fn counts(&self, ref_: &V) -> V {
        self.s().open_counts(&self.all(ref_)).get("open")
    }
    pub fn drop(&self, ref_: &V) -> Result<V> {
        for finding in self.all(ref_).list() {
            self.forget(&finding);
        }
        Ok(V::Undefined)
    }
    pub fn prune(&self) {
        let old = js::now() - 90.0 * 86_400_000.0;
        for finding in self.data().values() {
            if finding.get("state") == "fixed" && date::time_of(&finding.get("last_seen")) < old {
                self.forget(&finding);
            }
        }
    }
}
