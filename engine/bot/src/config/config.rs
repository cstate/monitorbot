//! The monitors and the settings of the checks, from `MONITORBOT_CONFIG` and the environment. Call `env::load` first.
use crate::prelude::*;

/// `config`. The first call reads the file; every later call gives the same object.
pub fn config() -> Result<V> {
    thread_local!(static CONFIG: RefCell<Option<V>> = const { RefCell::new(None) });
    if let Some(known) = CONFIG.with_borrow(Clone::clone) {
        return Ok(known);
    }
    let config = load()?;
    CONFIG.set(Some(config.clone()));
    Ok(config)
}
fn filled(name: &str) -> Option<String> {
    env::get(name).filter(|text| !text.is_empty())
}
fn load() -> Result<V> {
    let setting = text::trim(&env::get("TESTMODE").unwrap_or_default()).to_lowercase();
    if !setting.is_empty() && !matches!(setting.as_str(), "true" | "false" | "1" | "yes" | "on") {
        log_warn!("TESTMODE is not \"true\" or \"false\", so MonitorBot stays in dry run. Set TESTMODE=false to go live.");
    }
    // Live mode publishes pages and notifies people, so only an explicit false selects it.
    // TESTMODE wins over the JSON file; an unset or empty TESTMODE leaves the file in charge.
    let test_mode = |file: &V| if setting.is_empty() { *file != false } else { setting != "false" };
    let number = |name: &str, fallback: f64| filled(name).map_or(fallback, |text| text::number(&text));
    let defaults = obj! {
        "deployment": obj! { "method": filled("DEPLOYMENT_METHOD").unwrap_or_else(|| "local".into()) }, // local, ftp, git, github, or gitlab
        "outputMode": "incident", // incident, any v7 recordType, announcement, or maintenance
        "publish": "auto", // auto: a failed check is public at once, as "not confirmed". ask: only after a yes. never: checks write no posts
        "clearAfter": 120000, // milliseconds that the checks must pass before an incident ends
        "testMode": test_mode(&true.into()), // Dry-run by default; explicitly opt into writes
        "runningMethod": filled("RUNNING_METHOD").unwrap_or_else(|| "cron".into()), // cron, single, or API-only server
        "checkInterval": number("CHECK_INTERVAL", 5000.0), // milliseconds, only for cron running method
        "parallelChecks": number("PARALLEL_CHECKS", 10.0), // how many checks may run at the same time
        "httpMonitor": obj! { "urls": arr![obj! {
            "id": "example-site", "name": "Example Site", "description": "This is an example website", "url": "https://www.example.com",
            "method": "GET", "expectStatus": 200, "followRedirect": false, "outputMode": "incident",
            "record": obj! { "pin": false, "severity": "none", "summary": "Short status-adjacent update shown by cState v7." }
        }] },
        "sslMonitor": obj! { "expirationThresholdDays": 14, "sites": arr![] }, // Warn if expiring within 14 days
        "dnsMonitor": obj! { "sites": arr![obj! {
            "name": "API", "url": "https://www.example.com", "dnsConfig": obj! { "host": "example.com", "recordType": "A", "expectedValue": "93.184.215.13" }
        }] },
        "portMonitor": obj! { "timeout": 5000, "sites": arr![] }, // Timeout in milliseconds
        "pingMonitor": obj! { "timeout": 5, "sites": arr![] }, // Timeout in seconds
        "escalationThreshold": 5, // Number of consecutive failures before escalating to 'down'
        "initialDelay": 2, // Number of initial consecutive failures to ignore (optional)
        "incidentMessages": obj! {
            "initial": "*Automated system alert* - We are sensing a disruption in our {{type}} monitor. This means that end users may experience issues with our \"{{site.name}}\". This may be temporary.",
            "escalated": "This issue has been ongoing for a number of consecutive checks and has been escalated to a **severe** status. A human has been alerted and will take action as soon as possible. For support, please contact us on the information present on this website's homepage.",
            "resolved": "The issue with our system \"{{site.name}}\" has been resolved."
        }
    };
    let Some(file) = filled("MONITORBOT_CONFIG") else { return Ok(defaults) };
    let external = V::parse_bytes(&std::fs::read(file)?)?;
    if !external.is_obj() {
        throw!("MONITORBOT_CONFIG must contain a JSON object.");
    }
    Ok(obj! {
        ..defaults, "httpMonitor": obj! { "urls": arr![] }, "dnsMonitor": obj! { "sites": arr![] }, ..&external,
        "testMode": test_mode(&external.get("testMode")), "runningMethod": filled("RUNNING_METHOD").map_or_else(|| external.get("runningMethod").or("cron"), V::from),
        "checkInterval": match filled("CHECK_INTERVAL") {
            Some(text) => text::number(&text),
            None => external.get("checkInterval").or(30000).num(),
        }
    })
}
