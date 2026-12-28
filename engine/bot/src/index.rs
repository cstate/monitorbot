//! The server: makes every service, connects them, and runs their work each second until a signal stops it.
use std::path::Path;

use tokio::signal::unix::{SignalKind, signal};

use crate::{
    api::{
        alerts::{Alerts, alert_notifier},
        asks::Asks,
        components::ComponentService,
        connectors::Connectors,
        devices::DeviceAlerts,
        events::EventDispatcher,
        http::HttpServer,
        limits::PlanLimits,
        lock::lock_state,
        records::RecordService,
        runtime::MonitorRuntime,
        server::{ApiServer, Services},
        site_design::SiteDesignService,
        skills::Skills,
        store::StateStore,
        team::TeamAccess,
    },
    config,
    integrations::slack::SlackApp,
    monitoring::{public_metrics::PublicMetrics, upstreams::Upstreams, vendors::Vendors},
    prelude::*,
    response::{
        coordination::Coordination,
        delivery::{cloud_events, cloud_notifier, create_cloud_webhook, create_delivery, team_notifier},
        confirm::Confirm,
        maintenance::Maintenance,
        oncall::OnCall,
        subscriber_delivery::create_subscriber_delivery,
        subscribers::Subscribers,
        this_computer::engine_notifier,
    },
    security::service::SecurityService,
    setup::site::Site,
    utils::deployer::Deployer,
    workers::coordinator::WorkerCoordinator,
};

/// Runs the server with the settings of the environment. The answer is the exit code.
pub async fn run() -> i32 {
    env::load(".env");
    match start().await {
        Ok(code) => code,
        Err(error) => {
            log_error!("{error}");
            1
        }
    }
}

async fn start() -> Result<i32> {
    let (settings, api) = (config::config::config()?, config::api::load()?);
    let (method, dry_run) = (settings.get("runningMethod").text(), settings.get("testMode").truthy());
    need!(matches!(method.as_str(), "cron" | "single" | "server"), "RUNNING_METHOD must be cron, single, or server.");
    need!(method != "server" || api.enabled, "Server mode requires MONITORBOT_API_ENABLED=true.");
    need!(method != "single" || !api.enabled, "Use cron or server mode when enabling the API.");
    need!(method != "cron" || settings.get("checkInterval").as_num().is_some_and(|ms| ms.is_finite() && ms >= 1000.0), "checkInterval must be at least 1000 milliseconds.");
    // A CI job runs once and often stores only api-state.json between runs, so the check history stays in that file there.
    let store = StateStore::new(&api.state_directory, method == "single")?;
    let lock = lock_state(&store.directory)?;
    env::set("MONITORBOT_STATE_DIR", &store.directory.to_string_lossy());
    // Adopt the legacy incident state once, without changing the old file.
    let (legacy, incidents) = (Path::new("incident_state.json"), store.directory.join("incident_state.json"));
    if legacy.exists() && !incidents.exists() {
        std::fs::copy(legacy, incidents)?;
    }
    let team = TeamAccess::new(store.clone(), api.team.clone())?;
    let subscribers = Subscribers::new(store.clone(), api.subscriptions.clone(), create_subscriber_delivery(api.subscriptions.get("targets")), dry_run)?;
    let (url, secret) = (api.cloud_webhook_url.clone(), api.cloud_webhook_secret.clone());
    let (site_url, dashboard_url) = (api.subscriptions.get("siteURL"), api.dashboard_url.clone());
    let cloud_send = create_cloud_webhook(&url, &secret, dry_run, 2, 1000.0)?;
    let events = EventDispatcher::new(store.clone(), api.outbound.clone(), dry_run, subscribers.clone(), site_url.clone(), dashboard_url.clone(), cloud_events(cloud_send.clone()))?;
    let records = RecordService::new(store.clone(), Deployer::new()?, dry_run, events.clone());
    let members: Rc<dyn Fn() -> V> = {
        let store = store.clone();
        Rc::new(move || store.get("oncall").get("members").or_else(V::obj))
    };
    // Optional hosted-backend webhook: asks and pages reach the native apps through it.
    let cloud_notify = cloud_notifier(cloud_send, members.clone());
    // Asks and pages also go to the chat channels and webhooks that want them.
    let team_notify = team_notifier(cloud_notify.clone(), events.clone(), store.clone(), members);
    let oncall = OnCall::new(store.clone(), dry_run, create_delivery(), Some(team_notify.clone()), api.check_env.clone());
    let asks = Asks::new(store.clone(), Some(team_notify));
    // An alert is worth more tries than an ask: about 8 minutes, so a short outage of cState Cloud loses none.
    let alert_send = create_cloud_webhook(&url, &secret, dry_run, 8, 2000.0)?;
    let alerts = Alerts::new(store.clone(), alert_send.is_some() && !dry_run, Some(alert_notifier(alert_send, events.clone(), store.clone())));
    let devices = DeviceAlerts::new(store.clone(), events.clone());
    let connectors = Connectors::new(store.clone(), events.clone(), site_url, dashboard_url)?;
    let skills = Skills::new(api.skills.directory.clone(), api.skills.enabled, api.skills.environment.clone());
    let coordination = Coordination::new(store.clone(), records.clone(), oncall.clone());
    let maintenance = Maintenance::new(store.clone(), records.clone(), events.clone());
    let slack = SlackApp::new(store.clone(), records.clone(), oncall.clone(), coordination.clone(), maintenance.clone(), api.slack.clone())?;
    let runtime = MonitorRuntime::new(settings.clone(), store.clone(), events.clone(), oncall.clone(), alerts.clone(), api.check_env.clone())?;
    let workers = WorkerCoordinator::new(store.clone(), runtime.clone(), records.clone(), api.workers.clone())?;
    let confirm = Confirm::new(store.clone(), asks.clone(), records.clone(), runtime.clone());
    let components = ComponentService::new(store.clone(), runtime.clone(), Deployer::new()?, dry_run);
    let site_design = SiteDesignService::new(store.clone(), Deployer::new()?, dry_run);
    let public_metrics = PublicMetrics::new(store.clone(), runtime.clone(), Deployer::new()?, dry_run, api.metric_sources.clone(), api.metric_poll_seconds, api.metric_auto_publish)?;
    let upstreams = Upstreams::new(store.clone(), Deployer::new()?, dry_run, api.upstream_sources.clone(), api.upstream_poll_seconds, api.upstream_auto_publish)?;
    let vendors = Vendors::new(store.clone(), upstreams.clone(), runtime.clone());
    // Plan limits from cState Cloud. A MonitorBot that never received any has none.
    let plan = PlanLimits::new(&store.directory)?;
    // On the Mac of one person the cState app starts this server. The alerts then go through the monitor that has the channels of that person.
    let security_notify: Notify = match api.engine_file.clone().filter(|_| !dry_run) {
        Some(file) => {
            let (cloud, engine) = (cloud_notify, engine_notifier(file));
            Rc::new(move |event, subject, ids| {
                cloud(event, subject, ids);
                engine(event, subject);
            })
        }
        None => cloud_notify,
    };
    // A site with posts of its own: the apps show them next to the posts that Monitor wrote.
    let named = |name: &str, other: &str| env::get(name).filter(|text| !text.is_empty()).unwrap_or_else(|| other.into());
    let site = api.site_adopt.then(|| Site::new(files::resolve([named("LOCAL_CSTATE_PATH", ".")]), store.clone(), records.clone(), components.clone(), api.site_pull, named("GIT_REMOTE", "origin"), named("GIT_BRANCH", "main")));
    let security = match api.security {
        true => Some(SecurityService::new(&store.directory.join("security"), events.clone(), oncall.clone(), security_notify, plan.clone(), asks.clone(), runtime.clone(), url, secret)?),
        false => None,
    };

    let (enabled, host, port) = (api.enabled, api.host.clone(), api.port);
    let server: Rc<RefCell<Option<HttpServer>>> = Rc::default();
    let stopping = Rc::new(Flag::default());
    let code = Rc::new(Cell::new(0));
    let services = Services {
        config: api,
        store: store.clone(),
        records: records.clone(),
        runtime: runtime.clone(),
        oncall: oncall.clone(),
        components,
        site_design,
        subscribers: subscribers.clone(),
        public_metrics: public_metrics.clone(),
        coordination,
        maintenance: maintenance.clone(),
        slack: slack.clone(),
        upstreams: upstreams.clone(),
        vendors: vendors.clone(),
        team,
        workers: workers.clone(),
        asks: asks.clone(),
        skills,
        security: security.clone(),
        devices,
        connectors,
        limits: plan,
        alerts,
    };
    let report = {
        let (code, single) = (code.clone(), method == "single");
        move |result: V| {
            if !result.get("failed").is_empty() {
                log_error!("Monitor execution/publication failed for: {}.", result.get("failed").join(", "));
                if single {
                    code.set(1);
                }
            }
        }
    };
    let work = async {
        if let Some(site) = &site {
            if let Err(error) = site.read().await {
                log_error!("The status site was not read: {error}");
            }
        }
        if enabled {
            need!(port.fract() == 0.0 && (1.0..=65535.0).contains(&port), "Invalid API port.");
            let api = ApiServer::new(services)?;
            let handler = move |request| api.clone().answer(request).boxed_local();
            server.replace(Some(HttpServer::listen(&host, port as u16, Rc::new(handler)).await?));
            log_info!("MonitorBot API listening on {host}:{port} (dry-run: {dry_run}).");
        }
        if method != "server" {
            report(runtime.run(&V::Undefined, None, false).await?);
        }
        if method == "single" {
            events.flush().await?;
            oncall.tick().await?;
            subscribers.flush().await?;
            return Ok(());
        }
        let mut second = tokio::time::interval(std::time::Duration::from_secs(1));
        second.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        second.tick().await;
        // Nobody waits for this work: a slow service must not hold up the others. Each one takes care that it runs once at a time.
        macro_rules! start {
            ($service:expr, $work:ident, |$error:ident| $text:expr) => {{
                let service = $service.clone();
                spawn(async move {
                    if let Err($error) = service.$work().await {
                        log_error!("{}", $text);
                    }
                });
            }};
        }
        loop {
            second.tick().await;
            if method == "cron" && !runtime.running.get() {
                let (runtime, report) = (runtime.clone(), report.clone());
                spawn(async move {
                    match runtime.run(&V::Undefined, None, true).await {
                        Ok(result) => report(result),
                        Err(error) => log_error!("{}", if error.status == 409 { "Skipping overlapping monitor run." } else { "Monitor run failed." }),
                    }
                });
            }
            start!(events, flush, |_error| "Outbound delivery failed; event remains queued.");
            start!(vendors, tick, |error| format!("The look at the vendors failed: {error}"));
            start!(upstreams, tick, |_error| "Upstream collection failed; previous snapshot retained.");
            start!(slack, flush, |_error| "Slack processing failed; inspect private state.");
            start!(confirm, tick, |error| format!("A question about a post waits for its next try: {error}"));
            start!(maintenance, tick, |_error| "Maintenance processing failed; inspect private state.");
            start!(oncall, tick, |_error| "On-call processing failed; inspect the private state and delivery configuration.");
            start!(records, tick, |error| format!("A record is not published yet; MonitorBot tries again: {error}"));
            start!(workers, tick, |error| format!("A worker result is not published yet; MonitorBot tries again: {error}"));
            start!(asks, tick, |_error| "Ask expiry failed; inspect the private state.");
            start!(subscribers, flush, |_error| "Subscriber delivery remains queued; inspect private delivery configuration.");
            start!(public_metrics, tick, |_error| "Metric collection failed; existing public data was retained.");
            if let Some(site) = &site {
                start!(site, tick, |error| format!("The status site was not read: {error}"));
            }
            if let Some(security) = &security {
                start!(security, tick, |_error| "Security watch failed; inspect the security state directory.");
            }
        }
    };
    let (mut term, mut int) = (signal(SignalKind::terminate())?, signal(SignalKind::interrupt())?);
    let done: Result<()> = tokio::select! {
        done = work => done,
        _ = term.recv() => Ok(()),
        _ = int.recv() => Ok(()),
    };
    if let Err(error) = done {
        log_error!("MonitorBot startup failed: {error}");
        code.set(1);
    }

    stopping.set(true);
    asks.stop();
    for flag in [&oncall.stopping, &subscribers.stopping, &public_metrics.stopping, &slack.stopping, &upstreams.stopping].into_iter().chain(site.as_ref().map(|site| &site.stopping)) {
        flag.set(true);
    }
    if let Some(security) = &security {
        if let Err(error) = security.stop().await {
            log_error!("cState Security did not stop cleanly: {error}");
        }
    }
    if let Some(server) = server.take() {
        server.close().await;
    }
    store.idle().await;
    let running = || {
        [&runtime.running, &events.running, &subscribers.running, &public_metrics.running, &records.running, &workers.running, &maintenance.running, &slack.running, &upstreams.running].iter().any(|flag| flag.get())
            || oncall.running()
            || site.as_ref().is_some_and(|site| site.running.get())
    };
    while running() {
        js::sleep(50.0).await;
    }
    lock.unlock();
    Ok(code.get())
}
