//! `mail`: gives one message from a mail pipe to the API.
use super::{args::parse_args, input::Input, parse_json};
use crate::{
    client::{LOCAL, api_base, api_url},
    prelude::*,
};

const LIMIT: usize = 2 * 1024 * 1024;

pub async fn run(args: &[String]) -> Result<i32> {
    env::load(".env");
    let values = parse_args(args, &[("source", true), ("file", true)], false)?.values;
    let source = values.get("source");
    if !re!(r"^[a-z0-9-]{1,35}$").test(source.s()) {
        throw!("Use --source CONFIGURED_ID [--file message.eml]; otherwise reads stdin.");
    }
    let Some(base) = api_base(&Some(env::text("MONITORBOT_API_URL")).filter(|url| !url.is_empty()).unwrap_or_else(|| LOCAL.into()))? else { throw!("Use HTTPS remotely or HTTP on loopback.") };
    let token = env::text("MONITORBOT_API_TOKEN");
    if token.is_empty() {
        throw!("Set a private write-scoped MONITORBOT_API_TOKEN for the trusted local mail pipe.");
    }
    let raw = Input::of(values.get("file").s()).read(LIMIT, "Mail exceeds 2 MiB.").await?;
    let init = Init::post(raw).redirect(Redirect::Error).timeout(60_000.0).header("Authorization", format!("Bearer {token}")).header("Content-Type", "message/rfc822");
    let response = fetch(&api_url(&base, &format!("mail/{source}"))?, init).await?;
    let ok = response.ok();
    log_info!("{}", parse_json(&response.text().await?)?.json_pretty());
    Ok(i32::from(!ok))
}
