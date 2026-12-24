//! The monitor on this computer has the channels of the person: the iPhone, Slack and the others. News about security goes through it.
use std::path::{Path, PathBuf};

use crate::prelude::*;

fn level_of(event: &str) -> Option<&'static str> {
    Some(match event {
        "security.finding" | "security.scan" => "normal",
        "security.response" => "time-sensitive",
        "security.digest" => "quiet",
        _ => return None,
    })
}

/// `file` is engine.json of the engine on this Mac: `{ port, token }`. It is read each time, because a restart can change both.
pub fn engine_notifier(file: PathBuf) -> Rc<dyn Fn(&str, &V)> {
    engine_notifier_with(file, crate::fetch::net(), 5000.0, 6)
}
fn engine_notifier_with(file: PathBuf, fetch: Fetch, wait: f64, tries: u32) -> Rc<dyn Fn(&str, &V)> {
    Rc::new(move |event, subject| {
        let Some(level) = level_of(event) else { return };
        let repo = subject.get("repo");
        let body = obj! {
            "key": text::cut(&format!("security:{}", subject.get("id").text()), 200), "title": text::cut(&subject.get("title").or("Security").text(), 200),
            "message": subject.get("detail").or_else(|| if repo.truthy() { v(format!("cState Security looked at {}.", repo.text())) } else { v("cState Security") }),
            "level": if event == "security.finding" && subject.get("severity") == "critical" { "time-sensitive" } else { level }, "source": "cState Security"
        }
        .json();
        let (file, fetch) = (file.clone(), fetch.clone());
        spawn(async move {
            for left in (0..tries).rev() {
                match post(&file, &fetch, &body).await {
                    Ok(()) => return,
                    Err(_) if left > 0 => js::sleep(wait).await,
                    Err(error) => log_error!("The monitor on this computer did not take a security alert: {error}"),
                }
            }
        });
    })
}
async fn post(file: &Path, fetch: &Fetch, body: &str) -> Result<()> {
    let raw = std::fs::read(file).map_err(|error| {
        let error = Error::from(error);
        Error::new(format!("{error}, open '{}'", file.display()))
    })?;
    let engine = V::parse_bytes(&raw)?;
    if engine.is_nullish() {
        throw!("Cannot destructure property 'port' of 'JSON.parse(...)' as it is null.");
    }
    let init = Init::post(body).header("Authorization", format!("Bearer {}", engine.get("token").text())).header("Content-Type", "application/json").timeout(10000.0);
    let answer = fetch(format!("http://127.0.0.1:{}/v1/alerts", v(engine.get("port").num()).text()), init).await?;
    if !answer.ok() {
        throw!("it answered with status {}", answer.status);
    }
    Ok(())
}
