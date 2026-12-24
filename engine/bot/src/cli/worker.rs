//! `worker`: runs the checks that a coordinator gives to this computer.
use tokio::signal::unix::{SignalKind, signal};

use super::args::parse_args;
use crate::{prelude::*, workers::client::work_once};

pub async fn run(args: &[String]) -> Result<i32> {
    env::load(".env");
    let once = parse_args(args, &[("once", false)], false)?.values.get("once").truthy();
    let [url, token, id] = ["MONITORBOT_COORDINATOR_URL", "MONITORBOT_WORKER_TOKEN", "MONITORBOT_WORKER_ID"].map(env::text);
    if url.is_empty() || token.is_empty() || id.is_empty() {
        throw!("Set MONITORBOT_COORDINATOR_URL, MONITORBOT_WORKER_ID and MONITORBOT_WORKER_TOKEN in the worker environment.");
    }
    let stopping = Rc::new(Flag::default());
    let (flag, mut interrupt, mut terminate) = (stopping.clone(), signal(SignalKind::interrupt())?, signal(SignalKind::terminate())?);
    spawn(async move {
        loop {
            let which = tokio::select! { _ = interrupt.recv() => libc::SIGINT, _ = terminate.recv() => libc::SIGTERM };
            // The first signal lets the check end. The second one ends the program as if nobody listened.
            if flag.get() {
                // SAFETY: gives the signal its usual effect back and sends it to this program.
                unsafe {
                    libc::signal(which, libc::SIG_DFL);
                    libc::raise(which);
                }
            }
            flag.set(true);
        }
    });
    loop {
        let (mut delay, mut code) = (1000.0, 0);
        match work_once(&url, &token, &id).await {
            Ok(result) => {
                delay = result.get("pollAfterMs").or(delay).num();
                log_info!("{}", result.json());
            }
            Err(error) => {
                log_error!("{error}");
                code = i32::from(once);
            }
        }
        if once || stopping.get() {
            return Ok(code);
        }
        js::sleep(delay).await;
        if stopping.get() {
            return Ok(0);
        }
    }
}
