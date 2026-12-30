//! Everything the engine keeps, in one SQLite file. The history is rows, so 100 monitors for a year stay small and fast.

use super::Refusal;
use crate::time::{iso, now_ms};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;
use serde_json::{Value, json};
use std::path::Path;
use std::sync::{Mutex, MutexGuard};

/// Single checks stay this long. The totals of each day stay two years.
const SAMPLE_DAYS: i64 = 90;
const DAY: i64 = 86_400_000;

#[derive(Clone, Debug, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Sample { pub at: i64, pub ok: bool, pub latency_ms: Option<i64>, pub reason: Option<String> }

pub struct Store {
    db: Mutex<Connection>,
    /// The data folder of this program.
    pub folder: std::path::PathBuf,
}

impl Store {
    pub fn open(path: &Path) -> anyhow::Result<Self> {
        let db = Connection::open(path)?;
        db.busy_timeout(std::time::Duration::from_secs(5))?;
        db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA secure_delete=ON;
            CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS monitors(id TEXT PRIMARY KEY, config TEXT NOT NULL, paused INTEGER NOT NULL DEFAULT 0, archived INTEGER, created INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS samples(monitor TEXT NOT NULL, at INTEGER NOT NULL, ok INTEGER NOT NULL, latency INTEGER, reason TEXT, PRIMARY KEY(monitor, at)) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS days(monitor TEXT NOT NULL, day INTEGER NOT NULL, observed INTEGER NOT NULL, up INTEGER NOT NULL, checks INTEGER NOT NULL, fails INTEGER NOT NULL, latency INTEGER NOT NULL, PRIMARY KEY(monitor, day)) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS records(id TEXT PRIMARY KEY, data TEXT NOT NULL, date TEXT NOT NULL) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS alerts(id TEXT PRIMARY KEY, key TEXT, state TEXT NOT NULL, data TEXT NOT NULL, created INTEGER NOT NULL) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS channels(id TEXT PRIMARY KEY, data TEXT NOT NULL) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS asks(id TEXT PRIMARY KEY, data TEXT NOT NULL, state TEXT NOT NULL, expires INTEGER NOT NULL) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS peers(id TEXT PRIMARY KEY, name TEXT NOT NULL, role TEXT NOT NULL, person TEXT NOT NULL, kind TEXT NOT NULL, created INTEGER NOT NULL, seen INTEGER, space TEXT) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS locations(id TEXT PRIMARY KEY, name TEXT NOT NULL, created INTEGER NOT NULL) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS invites(hash TEXT PRIMARY KEY, purpose TEXT NOT NULL, name TEXT NOT NULL, role TEXT NOT NULL, person TEXT NOT NULL, expires INTEGER NOT NULL, space TEXT) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS library(person TEXT PRIMARY KEY, data TEXT NOT NULL) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS answers(key TEXT PRIMARY KEY, fingerprint TEXT NOT NULL, status INTEGER NOT NULL, body TEXT NOT NULL, at INTEGER NOT NULL) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS sends(alert TEXT NOT NULL, event TEXT NOT NULL, channel TEXT NOT NULL, via TEXT NOT NULL, at INTEGER NOT NULL, next INTEGER NOT NULL, tries INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(alert, event, via, channel)) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS mesh(slot TEXT PRIMARY KEY, data TEXT NOT NULL, updated INTEGER NOT NULL, expires INTEGER NOT NULL) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS agents(id TEXT PRIMARY KEY, name TEXT NOT NULL, monitors INTEGER NOT NULL DEFAULT 0, created INTEGER NOT NULL, seen INTEGER, ended INTEGER) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS browsers(id TEXT PRIMARY KEY, name TEXT NOT NULL, created INTEGER NOT NULL, expires INTEGER NOT NULL, seen INTEGER) WITHOUT ROWID;
            PRAGMA user_version=1;")?;
        db.execute_batch(super::remote::TABLES)?;
        Ok(Self { db: Mutex::new(db), folder: path.parent().unwrap_or(Path::new(".")).to_owned() })
    }
    /// A panic in one request must not stop the others.
    pub fn db(&self) -> MutexGuard<'_, Connection> { self.db.lock().unwrap_or_else(|e| e.into_inner()) }

    pub fn meta(&self, key: &str) -> rusqlite::Result<Option<String>> { self.db().query_row("SELECT value FROM meta WHERE key=?1", [key], |r| r.get(0)).optional() }
    pub fn set_meta(&self, key: &str, value: &str) -> rusqlite::Result<()> { self.db().execute("INSERT INTO meta VALUES(?1,?2) ON CONFLICT(key) DO UPDATE SET value=?2", [key, value]).map(|_| ()) }

    pub fn delete_meta(&self, key: &str) -> rusqlite::Result<()> { self.db().execute("DELETE FROM meta WHERE key=?1", [key]).map(|_| ()) }
    /// The rest of each key that starts with `start`.
    pub fn keys(&self, start: &str) -> rusqlite::Result<Vec<String>> {
        let db = self.db();
        let mut q = db.prepare_cached("SELECT substr(key, length(?1) + 1) FROM meta WHERE substr(key, 1, length(?1)) = ?1 ORDER BY key")?;
        q.query_map([start], |r| r.get(0))?.collect()
    }

    // MARK: monitors

    pub fn monitors(&self) -> rusqlite::Result<Vec<(Value, bool)>> {
        let db = self.db();
        let mut q = db.prepare_cached("SELECT config, paused FROM monitors WHERE archived IS NULL ORDER BY created, id")?;
        q.query_map([], |r| Ok((text(r.get(0)?), r.get(1)?)))?.collect()
    }
    pub fn save_monitor(&self, config: &Value) -> rusqlite::Result<()> {
        self.db().execute("INSERT INTO monitors(id, config, created) VALUES(?1,?2,?3) ON CONFLICT(id) DO UPDATE SET config=?2, archived=NULL", params![config["id"].as_str(), config.to_string(), now_ms()]).map(|_| ())
    }
    pub fn pause_monitor(&self, id: &str, on: bool) -> rusqlite::Result<()> { self.db().execute("UPDATE monitors SET paused=?2 WHERE id=?1", params![id, on]).map(|_| ()) }
    /// The history of an archived monitor stays, and a restore brings it back.
    pub fn archive_monitor(&self, id: &str) -> rusqlite::Result<bool> { Ok(self.db().execute("UPDATE monitors SET archived=?2 WHERE id=?1 AND archived IS NULL", params![id, now_ms()])? > 0) }
    pub fn restore_monitor(&self, id: &str) -> rusqlite::Result<Option<(Value, bool)>> {
        let db = self.db();
        if db.execute("UPDATE monitors SET archived=NULL WHERE id=?1 AND archived IS NOT NULL", [id])? == 0 { return Ok(None); }
        db.query_row("SELECT config, paused FROM monitors WHERE id=?1", [id], |r| Ok((text(r.get(0)?), r.get(1)?))).optional()
    }
    /// An archived monitor still owns its id, so a new monitor cannot take over its history.
    pub fn has_monitor(&self, id: &str) -> rusqlite::Result<bool> { self.db().query_row("SELECT EXISTS(SELECT 1 FROM monitors WHERE id=?1)", [id], |r| r.get(0)) }

    // MARK: history

    /// Adds one check. `limit` is the longest time that two checks can be apart and still count as watched.
    pub fn add_sample(&self, monitor: &str, s: &Sample, limit: i64) -> rusqlite::Result<()> {
        let mut db = self.db();
        let tx = db.transaction()?;
        let before: Option<(i64, bool)> = tx.query_row("SELECT at, ok FROM samples WHERE monitor=?1 AND at<?2 ORDER BY at DESC LIMIT 1", params![monitor, s.at], |r| Ok((r.get(0)?, r.get(1)?))).optional()?;
        tx.execute("INSERT OR REPLACE INTO samples VALUES(?1,?2,?3,?4,?5)", params![monitor, s.at, s.ok, s.latency_ms, s.reason])?;
        tx.execute("INSERT INTO days VALUES(?1,?2,0,0,1,?3,?4) ON CONFLICT DO UPDATE SET checks=checks+1, fails=fails+?3, latency=latency+?4", params![monitor, s.at.div_euclid(DAY), !s.ok, s.latency_ms.unwrap_or(0)])?;
        // The state of the earlier check holds until this one. A longer silence is time nobody watched.
        let span = |from: i64, to: i64, ok: bool, sign: i64| -> rusqlite::Result<()> {
            let mut at = from;
            while at < to && to - from <= limit {
                let day = at.div_euclid(DAY);
                let end = to.min((day + 1) * DAY);
                let (time, up) = ((end - at) * sign, if ok { (end - at) * sign } else { 0 });
                tx.execute("INSERT INTO days VALUES(?1,?2,max(0,?3),max(0,?4),0,0,0) ON CONFLICT DO UPDATE SET observed=max(0,observed+?3), up=max(0,up+?4)", params![monitor, day, time, up])?;
                at = end;
            }
            Ok(())
        };
        // A backup sends its checks late, between two that are here. The time between those two counted with the state of the first one.
        let after: Option<i64> = tx.query_row("SELECT at FROM samples WHERE monitor=?1 AND at>?2 ORDER BY at LIMIT 1", params![monitor, s.at], |r| r.get(0)).optional()?;
        if let (Some((from, ok)), Some(to)) = (before, after) { span(from, to, ok, -1)?; }
        if let Some((from, ok)) = before { span(from, s.at, ok, 1)?; }
        if let Some(to) = after { span(s.at, to, s.ok, 1)?; }
        tx.commit()
    }
    pub fn last_sample(&self, monitor: &str) -> rusqlite::Result<Option<Sample>> {
        self.db().query_row("SELECT at, ok, latency, reason FROM samples WHERE monitor=?1 ORDER BY at DESC LIMIT 1", [monitor], sample).optional()
    }
    pub fn has_sample_near(&self, monitor: &str, at: i64, distance: i64) -> rusqlite::Result<bool> {
        self.db().query_row("SELECT EXISTS(SELECT 1 FROM samples WHERE monitor=?1 AND at BETWEEN ?2 AND ?3)", params![monitor, at - distance, at + distance], |r| r.get(0))
    }
    /// The oldest checks first.
    pub fn first_samples(&self, monitor: &str, max: i64) -> rusqlite::Result<Vec<Sample>> {
        let db = self.db();
        let mut q = db.prepare_cached("SELECT at, ok, latency, reason FROM samples WHERE monitor=?1 ORDER BY at LIMIT ?2")?;
        q.query_map(params![monitor, max], sample)?.collect()
    }
    /// Forgets the checks up to `until`, with the totals of the days when nothing is left.
    pub fn delete_samples(&self, monitor: &str, until: i64) -> rusqlite::Result<()> {
        let db = self.db();
        db.execute("DELETE FROM samples WHERE monitor=?1 AND at<=?2", params![monitor, until])?;
        db.execute("DELETE FROM days WHERE monitor=?1 AND NOT EXISTS(SELECT 1 FROM samples WHERE monitor=?1)", [monitor]).map(|_| ())
    }
    /// The checks from `from` to `to`, thinned to about `max`. A failure and the check that ends it are never left out.
    pub fn samples(&self, monitor: &str, from: i64, to: i64, max: i64) -> rusqlite::Result<Vec<Sample>> {
        let db = self.db();
        let count: i64 = db.query_row("SELECT count(*) FROM samples WHERE monitor=?1 AND at BETWEEN ?2 AND ?3", params![monitor, from, to], |r| r.get(0))?;
        let step = (count / max).max(1);
        let mut q = db.prepare_cached("SELECT at, ok, latency, reason FROM (SELECT *, row_number() OVER (ORDER BY at DESC) n, lag(ok) OVER (ORDER BY at) before FROM samples WHERE monitor=?1 AND at BETWEEN ?2 AND ?3) WHERE n % ?4 = 1 OR ?4 = 1 OR NOT ok OR before = 0 ORDER BY at")?;
        q.query_map(params![monitor, from, to, step], sample)?.collect()
    }
    /// Watched time and up time in milliseconds, for whole days in UTC.
    pub fn days(&self, monitor: &str, from: i64) -> rusqlite::Result<Vec<Value>> {
        let db = self.db();
        let mut q = db.prepare_cached("SELECT day, observed, up, checks, fails, latency FROM days WHERE monitor=?1 AND day>=?2 ORDER BY day")?;
        q.query_map(params![monitor, from.div_euclid(DAY)], |r| {
            let (day, observed, up, checks, fails, latency): (i64, i64, i64, i64, i64, i64) = (r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?);
            Ok(json!({ "date": &iso(day * DAY)[..10], "observedMs": observed, "upMs": up, "checks": checks, "failures": fails, "averageMs": if checks > 0 { Some(latency / checks) } else { None } }))
        })?.collect()
    }
    pub fn tidy(&self) -> rusqlite::Result<()> {
        let now = now_ms();
        let db = self.db();
        db.execute("DELETE FROM samples WHERE at<?1", [now - SAMPLE_DAYS * DAY])?;
        db.execute("DELETE FROM days WHERE day<?1", [now / DAY - 731])?;
        db.execute("DELETE FROM alerts WHERE state='resolved' AND created<?1", [now - SAMPLE_DAYS * DAY])?;
        db.execute("DELETE FROM answers WHERE at<?1", [now - DAY])?;
        db.execute("DELETE FROM sends WHERE at<?1", [now - DAY])?;
        db.execute("DELETE FROM invites WHERE expires<?1", [now])?;
        db.execute("DELETE FROM asks WHERE expires<?1", [now - 30 * DAY])?;
        Ok(())
    }

    // MARK: documents

    pub fn all(&self, table: Table) -> rusqlite::Result<Vec<Value>> {
        let db = self.db();
        let mut q = db.prepare_cached(match table {
            Table::Records => "SELECT data FROM records ORDER BY date DESC, id LIMIT 2000",
            Table::Alerts => "SELECT data FROM alerts ORDER BY created DESC, id LIMIT 500",
            Table::Channels => "SELECT data FROM channels ORDER BY id",
            Table::Asks => "SELECT data FROM asks ORDER BY expires DESC LIMIT 500",
        })?;
        q.query_map([], |r| Ok(text(r.get(0)?)))?.collect()
    }
    pub fn one(&self, table: Table, id: &str) -> rusqlite::Result<Option<Value>> {
        self.db().query_row(&format!("SELECT data FROM {} WHERE id=?1", table.name()), [id], |r| Ok(text(r.get(0)?))).optional()
    }
    pub fn save(&self, table: Table, v: &Value) -> rusqlite::Result<()> {
        let (id, data, db) = (v["id"].as_str(), v.to_string(), self.db());
        match table {
            Table::Records => db.execute("INSERT OR REPLACE INTO records VALUES(?1,?2,?3)", params![id, data, v["date"].as_str()]),
            Table::Alerts => db.execute("INSERT OR REPLACE INTO alerts VALUES(?1,?2,?3,?4,?5)", params![id, v["key"].as_str(), v["state"].as_str(), data, v["createdMs"].as_i64()]),
            Table::Channels => db.execute("INSERT OR REPLACE INTO channels VALUES(?1,?2)", params![id, data]),
            Table::Asks => db.execute("INSERT OR REPLACE INTO asks VALUES(?1,?2,?3,?4)", params![id, data, v["state"].as_str(), v["expiresMs"].as_i64()]),
        }.map(|_| ())
    }
    pub fn delete(&self, table: Table, id: &str) -> rusqlite::Result<bool> { Ok(self.db().execute(&format!("DELETE FROM {} WHERE id=?1", table.name()), [id])? > 0) }
    /// Closes a request that waits. False when it has an answer already.
    pub fn close_ask(&self, v: &Value) -> rusqlite::Result<bool> {
        Ok(self.db().execute("UPDATE asks SET data=?2, state=?3 WHERE id=?1 AND state='pending'", params![v["id"].as_str(), v.to_string(), v["state"].as_str()])? > 0)
    }
    /// The requests that nobody answered in time.
    pub fn late_asks(&self, now: i64) -> rusqlite::Result<Vec<Value>> {
        let db = self.db();
        let mut q = db.prepare_cached("SELECT data FROM asks WHERE state='pending' AND expires<=?1")?;
        q.query_map([now], |r| Ok(text(r.get(0)?)))?.collect()
    }
    /// The alert that is not over yet for this problem.
    /// Saves an alert only while it is open. False when somebody took it or ended it.
    pub fn save_open(&self, v: &Value) -> rusqlite::Result<bool> {
        Ok(self.db().execute("UPDATE alerts SET data=?2 WHERE id=?1 AND state='open'", params![v["id"].as_str(), v.to_string()])? > 0)
    }
    pub fn open_alert(&self, key: &str) -> rusqlite::Result<Option<Value>> {
        self.db().query_row("SELECT data FROM alerts WHERE key=?1 AND state<>'resolved' ORDER BY created DESC LIMIT 1", [key], |r| Ok(text(r.get(0)?))).optional()
    }

    // MARK: messages that wait

    pub fn post(&self, alert: &str, event: &str, channel: &str, via: &str) -> rusqlite::Result<()> {
        let now = now_ms();
        self.db().execute("INSERT OR IGNORE INTO sends(alert, event, channel, via, at, next) VALUES(?1,?2,?3,?4,?5,?5)", params![alert, event, channel, via, now]).map(|_| ())
    }
    /// Takes the messages that are due. Each one comes again after `lease`, unless `sent` or `later` says something else.
    pub fn due(&self, now: i64, lease: i64) -> rusqlite::Result<Vec<Send>> {
        let db = self.db();
        // A clock that went back must not hold a message for hours. And "it is over" waits until "it is down" had its first try.
        let mut q = db.prepare_cached("UPDATE sends SET next=?1+?2, tries=tries+1 WHERE (next<=?1 OR next>?1+3600000)
            AND NOT (event<>'alert.created' AND ?1-at<20000 AND EXISTS(SELECT 1 FROM sends c WHERE c.alert=sends.alert AND c.channel=sends.channel AND c.via=sends.via AND c.event='alert.created' AND c.tries<2)) RETURNING alert, event, channel, via, at, tries")?;
        q.query_map([now, lease], |r| Ok(Send { alert: r.get(0)?, event: r.get(1)?, channel: r.get(2)?, via: r.get(3)?, at: r.get(4)?, tries: r.get(5)? }))?.collect()
    }
    pub fn sent(&self, s: &Send) -> rusqlite::Result<()> { self.db().execute("DELETE FROM sends WHERE alert=?1 AND event=?2 AND channel=?3 AND via=?4", params![s.alert, s.event, s.channel, s.via]).map(|_| ()) }
    pub fn later(&self, s: &Send, next: i64) -> rusqlite::Result<()> { self.db().execute("UPDATE sends SET next=?5 WHERE alert=?1 AND event=?2 AND channel=?3 AND via=?4", params![s.alert, s.event, s.channel, s.via, next]).map(|_| ()) }

    // MARK: people and devices

    pub fn peers(&self) -> rusqlite::Result<Vec<Peer>> {
        let db = self.db();
        let mut q = db.prepare_cached("SELECT id, name, role, person, kind, created, seen, space FROM peers ORDER BY created")?;
        q.query_map([], |r| Ok(Peer { id: r.get(0)?, name: r.get(1)?, role: r.get(2)?, person: r.get(3)?, kind: r.get(4)?, created: r.get(5)?, seen: r.get(6)?, space: r.get(7)? }))?.collect()
    }
    pub fn save_peer(&self, p: &Peer) -> rusqlite::Result<()> {
        self.db().execute("INSERT INTO peers VALUES(?1,?2,?3,?4,?5,?6,?7,?8) ON CONFLICT(id) DO UPDATE SET name=?2, role=?3, person=?4, kind=?5, space=?8", params![p.id, p.name, p.role, p.person, p.kind, p.created, p.seen, p.space]).map(|_| ())
    }
    pub fn seen(&self, id: &str) -> rusqlite::Result<()> { self.db().execute("UPDATE peers SET seen=?2 WHERE id=?1", params![id, now_ms()]).map(|_| ()) }
    pub fn delete_peer(&self, id: &str) -> rusqlite::Result<bool> { Ok(self.db().execute("DELETE FROM peers WHERE id=?1", [id])? > 0) }
    /// The browsers that can look at this location now. They have a table of their own, so an engine that does not know them gives them nothing.
    pub fn browsers(&self) -> rusqlite::Result<Vec<Peer>> {
        let db = self.db();
        let mut q = db.prepare_cached("SELECT id, name, created, seen FROM browsers WHERE expires>?1 ORDER BY created")?;
        q.query_map([now_ms()], |r| { let id: String = r.get(0)?; Ok(Peer { person: super::browser::person(&id), id, name: r.get(1)?, role: super::browser::ROLE.into(), kind: super::browser::ROLE.into(), created: r.get(2)?, seen: r.get(3)?, space: None }) })?.collect()
    }
    pub fn save_browser(&self, id: &str, name: &str, expires: i64) -> rusqlite::Result<()> {
        let db = self.db();
        db.execute("DELETE FROM browsers WHERE expires<=?1", [now_ms()])?;
        db.execute("INSERT INTO browsers(id, name, created, expires) VALUES(?1,?2,?3,?4) ON CONFLICT(id) DO UPDATE SET name=?2, expires=?4", params![id, name, now_ms(), expires]).map(|_| ())
    }
    pub fn browser_seen(&self, id: &str) -> rusqlite::Result<()> { self.db().execute("UPDATE browsers SET seen=?2 WHERE id=?1", params![id, now_ms()]).map(|_| ()) }
    pub fn delete_browser(&self, id: &str) -> rusqlite::Result<bool> { Ok(self.db().execute("DELETE FROM browsers WHERE id=?1", [id])? > 0) }
    pub fn locations(&self) -> rusqlite::Result<Vec<(String, String)>> {
        let db = self.db();
        let mut q = db.prepare_cached("SELECT id, name FROM locations ORDER BY created")?;
        q.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect()
    }
    pub fn save_location(&self, id: &str, name: &str) -> rusqlite::Result<()> { self.db().execute("INSERT INTO locations VALUES(?1,?2,?3) ON CONFLICT(id) DO UPDATE SET name=?2", params![id, name, now_ms()]).map(|_| ()) }
    pub fn delete_location(&self, id: &str) -> rusqlite::Result<bool> { Ok(self.db().execute("DELETE FROM locations WHERE id=?1", [id])? > 0) }

    // MARK: AI apps on this computer

    pub fn agents(&self) -> rusqlite::Result<Vec<Agent>> {
        let db = self.db();
        let mut q = db.prepare_cached("SELECT id, name, monitors, created, seen, ended FROM agents ORDER BY created, id")?;
        q.query_map([], |r| Ok(Agent { id: r.get(0)?, name: r.get(1)?, monitors: r.get(2)?, created: r.get(3)?, seen: r.get(4)?, ended: r.get(5)? }))?.collect()
    }
    pub fn save_agent(&self, a: &Agent) -> rusqlite::Result<()> {
        self.db().execute("INSERT OR REPLACE INTO agents VALUES(?1,?2,?3,?4,?5,?6)", params![a.id, a.name, a.monitors, a.created, a.seen, a.ended]).map(|_| ())
    }
    pub fn agent_seen(&self, id: &str) -> rusqlite::Result<()> { self.db().execute("UPDATE agents SET seen=?2 WHERE id=?1", params![id, now_ms()]).map(|_| ()) }
    pub fn delete_agent(&self, id: &str) -> rusqlite::Result<bool> { Ok(self.db().execute("DELETE FROM agents WHERE id=?1", [id])? > 0) }

    // MARK: sealed items of the owner's devices

    /// Items that other items would add up to, without the one in `slot`.
    pub fn mesh_size(&self, slot: &str) -> rusqlite::Result<(usize, usize)> {
        let db = self.db();
        db.execute("DELETE FROM mesh WHERE expires<=?1", [now_ms()])?;
        db.query_row("SELECT count(*), coalesce(sum(length(data)),0) FROM mesh WHERE slot<>?1", [slot], |r| Ok((r.get::<_, i64>(0)? as usize, r.get::<_, i64>(1)? as usize)))
    }
    pub fn mesh_keep(&self, item: &super::mesh::Item) -> rusqlite::Result<bool> {
        Ok(self.db().execute("INSERT INTO mesh VALUES(?1,?2,?3,?4) ON CONFLICT(slot) DO UPDATE SET data=?2, updated=?3, expires=?4 WHERE ?3>updated", params![item.slot, item.data, item.updated, item.expires])? > 0)
    }
    pub fn mesh_index(&self) -> rusqlite::Result<Vec<(String, i64, i64)>> {
        let db = self.db();
        let mut q = db.prepare_cached("SELECT slot, updated, expires FROM mesh WHERE expires>?1 ORDER BY slot")?;
        q.query_map([now_ms()], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect()
    }
    pub fn mesh_item(&self, slot: &str) -> rusqlite::Result<Option<super::mesh::Item>> {
        self.db().query_row("SELECT slot, data, updated, expires FROM mesh WHERE slot=?1 AND expires>?2", params![slot, now_ms()], |r| Ok(super::mesh::Item { slot: r.get(0)?, data: r.get(1)?, updated: r.get(2)?, expires: r.get(3)? })).optional()
    }

    /// Only the hash of an invitation is stored.
    pub fn save_invite(&self, secret: &str, i: &Invite) -> rusqlite::Result<()> {
        self.db().execute("INSERT INTO invites VALUES(?1,?2,?3,?4,?5,?6,?7)", params![hash(secret), i.purpose, i.name, i.role, i.person, i.expires, i.space]).map(|_| ())
    }
    /// Takes an invitation out, so it works one time. The wrong use leaves it in place: a person can have mixed up two buttons.
    /// Somebody can join with a code now.
    pub fn has_invites(&self) -> rusqlite::Result<bool> { self.db().query_row("SELECT EXISTS(SELECT 1 FROM invites WHERE expires>?1)", [now_ms()], |r| r.get(0)) }
    pub fn take_invite(&self, secret: &str, purpose: &str) -> Result<Invite, Refusal> {
        let db = self.db();
        let hash = hash(secret);
        let found = db.query_row("DELETE FROM invites WHERE hash=?1 AND purpose=?2 RETURNING purpose, name, role, person, expires, space", [&hash, purpose], |r| Ok(Invite { purpose: r.get(0)?, name: r.get(1)?, role: r.get(2)?, person: r.get(3)?, expires: r.get(4)?, space: r.get(5)? })).optional()?;
        if let Some(invite) = found.filter(|i| i.expires > now_ms()) { return Ok(invite); }
        let other: bool = db.query_row("SELECT EXISTS(SELECT 1 FROM invites WHERE hash=?1 AND purpose<>?2)", [&hash, purpose], |r| r.get(0))?;
        Err(if other { Refusal(409, "This code is for another purpose.".into()) } else { Refusal(403, "This code is not valid any more. Make a new one.".into()) })
    }
    pub fn library(&self, person: &str) -> rusqlite::Result<Option<String>> { self.db().query_row("SELECT data FROM library WHERE person=?1", [person], |r| r.get(0)).optional() }
    pub fn save_library(&self, person: &str, data: &str) -> rusqlite::Result<()> { self.db().execute("INSERT OR REPLACE INTO library VALUES(?1,?2)", [person, data]).map(|_| ()) }

    // MARK: repeats

    /// The answer to the same change, sent again. Another change with the same key is refused.
    pub fn answered(&self, key: &str, fingerprint: &str) -> Result<Option<(u16, String)>, Refusal> {
        let found: Option<(String, u16, String)> = self.db().query_row("SELECT fingerprint, status, body FROM answers WHERE key=?1", [key], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).optional()?;
        match found {
            Some((f, ..)) if f != fingerprint => Err(Refusal(409, "This request key was already used for another change.".into())),
            found => Ok(found.map(|(_, status, body)| (status, body))),
        }
    }
    pub fn save_answer(&self, key: &str, fingerprint: &str, status: u16, body: &str) -> rusqlite::Result<()> {
        self.db().execute("INSERT OR REPLACE INTO answers VALUES(?1,?2,?3,?4,?5)", params![key, fingerprint, status, body, now_ms()]).map(|_| ())
    }
}

/// One message to one channel. `via` is the computer whose channel it is, when this one stands in for it.
pub struct Send { pub alert: String, pub event: String, pub channel: String, pub via: String, pub at: i64, pub tries: i64 }

#[derive(Clone, Copy)]
pub enum Table { Records, Alerts, Channels, Asks }
impl Table { fn name(self) -> &'static str { match self { Self::Records => "records", Self::Alerts => "alerts", Self::Channels => "channels", Self::Asks => "asks" } } }

/// An AI app on this computer. `monitors`: it may change them without asking. `ended`: a person took its access away.
#[derive(Clone, Debug)]
pub struct Agent { pub id: String, pub name: String, pub monitors: bool, pub created: i64, pub seen: Option<i64>, pub ended: Option<i64> }

/// A device or a person that may ask this engine. The id is its key.
#[derive(Clone, Debug, Serialize)]
pub struct Peer { pub id: String, pub name: String, pub role: String, pub person: String, pub kind: String, pub created: i64, pub seen: Option<i64>,
    /// The one workspace that this device sees. `None`: all of the location.
    pub space: Option<String> }
impl Peer {
    /// Access to one workspace is never access to the location: an admin could give himself the rest.
    pub fn limited(mut self) -> Self { if self.space.is_some() && self.role == "admin" { self.role = "editor".into(); } self }
}
pub struct Invite { pub purpose: String, pub name: String, pub role: String, pub person: String, pub expires: i64, pub space: Option<String> }

fn sample(r: &rusqlite::Row) -> rusqlite::Result<Sample> { Ok(Sample { at: r.get(0)?, ok: r.get(1)?, latency_ms: r.get(2)?, reason: r.get(3)? }) }
fn text(raw: String) -> Value { serde_json::from_str(&raw).unwrap_or_default() }
pub fn hash(secret: &str) -> String { use sha2::Digest; data_encoding::HEXLOWER.encode(&sha2::Sha256::digest(secret.trim().to_lowercase().as_bytes())) }
