use super::http_monitor::http_probe;
use crate::prelude::*;

pub(crate) async fn api_monitor(site: &V, dry_run: bool) -> Result<V> {
    http_probe(site, dry_run, "api-response").await
}
