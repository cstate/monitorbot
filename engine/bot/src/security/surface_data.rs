use std::sync::LazyLock;

use super::secrets::token_formats;
use crate::prelude::*;

/// Names that teams give to hosts. They find hosts that no certificate names.
const NAMES: [&str; 3] = [
    "www app api admin dashboard panel console portal login auth sso id accounts account my secure staging stage stg dev develop development test testing qa uat demo sandbox beta alpha preview next old legacy archive backup backups v1 v2 new",
    "mail webmail smtp imap mx mta email newsletter mailer autodiscover vpn remote gateway bastion jump ssh rdp proxy lb origin direct origin-www server server1 web web1 web2 db database mysql postgres pg redis cache queue mongo elastic search es kibana grafana prometheus metrics monitor monitoring status uptime logs log sentry",
    "git gitlab gitea code ci jenkins build deploy registry docker k8s kube cluster argocd rancher portainer traefik vault files file cdn static assets media img images upload uploads download downloads s3 storage minio ftp sftp share cloud nextcloud wiki docs doc help support helpdesk desk crm erp shop store billing pay payments checkout invoice blog news forum community chat meet jira confluence intranet internal office hr phpmyadmin pma adminer cpanel whm plesk webdisk n8n airflow metabase analytics matomo stats bi data ml ai mcp agent agents hooks webhook webhooks ws socket graphql mobile m",
];
pub fn names() -> V {
    NAMES.iter().flat_map(|row| row.split(' ')).collect()
}

/// A name that points to a service where the site is gone: anyone can register it there and answer in your name.
/// Each row: the pattern of the name, the pattern of the page, the service.
pub fn takeover() -> V {
    arr![
        arr![r"\.github\.io$", "There isn't a GitHub Pages site here", "GitHub Pages"],
        arr![r"\.herokuapp\.com$|\.herokudns\.com$", "No such app|no-such-app", "Heroku"],
        arr![r"\.s3[.-][\w.-]*amazonaws\.com$", "NoSuchBucket", "Amazon S3"],
        arr![r"\.netlify\.(app|com)$", "Not Found - Request ID", "Netlify"],
        arr![r"\.surge\.sh$", "project not found", "Surge"],
        arr![r"\.bitbucket\.io$", "Repository not found", "Bitbucket"],
        arr![r"\.fastly\.net$", "Fastly error: unknown domain", "Fastly"],
        arr![r"\.pantheonsite\.io$", "404 error unknown site", "Pantheon"],
        arr![r"\.ghost\.io$", "The thing you were looking for is no longer here|Site unavailable", "Ghost"],
        arr![r"\.zendesk\.com$", "Help Center Closed", "Zendesk"],
        arr![r"\.readthedocs\.io$", "unknown to Read the Docs", "Read the Docs"],
        arr![r"\.myshopify\.com$", "Sorry, this shop is currently unavailable", "Shopify"],
        arr![r"\.fly\.dev$", "404 Not Found", "Fly.io"],
        arr![r"\.webflow\.io$|proxy-ssl\.webflow\.com$", "The page you are looking for doesn't exist or has been moved", "Webflow"],
    ]
}
/// When the target name itself is gone, these providers let anyone take the name again.
pub fn claimable() -> &'static Re {
    re!(r"\.(azurewebsites\.net|cloudapp\.(net|azure\.com)|trafficmanager\.net|blob\.core\.windows\.net|azureedge\.net|azure-api\.net|herokuapp\.com|elasticbeanstalk\.com|s3[\w.-]*\.amazonaws\.com|github\.io|netlify\.(app|com)|vercel\.app|pages\.dev|workers\.dev|fly\.dev|onrender\.com|up\.railway\.app|web\.app|firebaseapp\.com)$")
}

/// A text for the patterns: one ASCII byte for each UTF-16 unit, so places count as on Node and a pattern needs one quick walk.
/// Letters that are not ASCII become a sign that no pattern asks for. Every kind of space stays a space, and every line end a line end.
pub struct Plain<'a> {
    pub text: std::borrow::Cow<'a, str>,
    pub original: &'a str,
}
impl<'a> Plain<'a> {
    pub fn new(original: &'a str) -> Plain<'a> {
        if original.is_ascii() && !original.contains('\r') {
            return Plain { text: original.into(), original };
        }
        let mut text = String::with_capacity(original.len());
        for c in original.chars() {
            match c {
                '\r' | '\u{2028}' | '\u{2029}' => text.push('\n'),
                c if c.is_ascii() => text.push(c),
                c if c.is_whitespace() && c != '\u{85}' || c == '\u{feff}' => text.push('\t'),
                c => (0..c.len_utf16()).for_each(|_| text.push('\u{2}')),
            }
        }
        Plain { text: text.into(), original }
    }
    /// The original text between two places of `text`.
    pub fn part(&self, from: usize, to: usize) -> &'a str {
        text::slice(self.original, from as isize, Some(to as isize))
    }
}
/// The first group of a match, when the match ends `after` bytes behind it, in the original text.
pub fn group<'a>(page: &Plain<'a>, found: &Found, after: usize) -> &'a str {
    page.part(found.end - after - found.s(1).len(), found.end - after)
}

/// A test for the content of a page.
pub type Test = fn(&str) -> bool;
macro_rules! plain_text {
    ($pattern:expr) => { plain_text!($pattern, "") };
    ($pattern:expr, $flags:expr) => { |body| !re!("<html|<!doctype", "i").test(&body[..body.len().min(500)]) && re!($pattern, $flags).test(body) };
}
macro_rules! page {
    ($pattern:expr) => { page!($pattern, "") };
    ($pattern:expr, $flags:expr) => { |body| re!($pattern, $flags).test(body) };
}
/// Files that must never be public. Each has a test for its content, so a page that answers 200 to everything is not a hit.
pub struct File {
    pub path: &'static str,
    pub test: Test,
    pub severity: &'static str,
    pub title: &'static str,
    pub detail: &'static str,
}
pub fn files() -> &'static [File] {
    const fn file(path: &'static str, test: Test, severity: &'static str, title: &'static str, detail: &'static str) -> File {
        File { path, test, severity, title, detail }
    }
    static ALL: [File; 22] = [
        file("/.env", plain_text!("^[A-Z][A-Z0-9_]*=", "m"), "critical", "The .env file is public", "It holds passwords and keys."),
        file("/.env.production", plain_text!("^[A-Z][A-Z0-9_]*=", "m"), "critical", "The .env.production file is public", "It holds passwords and keys."),
        file("/.env.backup", plain_text!("^[A-Z][A-Z0-9_]*=", "m"), "critical", "A copy of the .env file is public", "It holds passwords and keys."),
        file("/.git/HEAD", plain_text!(r"^ref: refs\/|^[0-9a-f]{40}\s*$"), "high", "The .git folder is public", "Anyone can rebuild the source code and its history."),
        file("/.svn/entries", plain_text!(r"^\d+\s"), "high", "The .svn folder is public", "Anyone can rebuild the source code."),
        file("/.aws/credentials", plain_text!("aws_access_key_id", "i"), "critical", "AWS credentials are public", ""),
        file("/.vscode/sftp.json", plain_text!(r#""(password|host)"\s*:"#), "critical", "An SFTP configuration is public", "It can hold a server password."),
        file("/storage/logs/laravel.log", plain_text!(r"\.(ERROR|INFO|WARNING|DEBUG):|Stack trace"), "high", "The application log is public", "Logs hold personal data, paths and sometimes keys."),
        file("/wp-config.php.bak", plain_text!("DB_PASSWORD"), "critical", "A copy of wp-config.php is public", "It holds the database password."),
        file("/backup.sql", plain_text!("CREATE TABLE|INSERT INTO|-- MySQL dump|PostgreSQL database dump"), "critical", "A database copy is public", ""),
        file("/dump.sql", plain_text!("CREATE TABLE|INSERT INTO|-- MySQL dump|PostgreSQL database dump"), "critical", "A database copy is public", ""),
        file("/database.sql", plain_text!("CREATE TABLE|INSERT INTO|-- MySQL dump|PostgreSQL database dump"), "critical", "A database copy is public", ""),
        file("/phpinfo.php", page!(r"<title>(PHP [\d.]+ - )?phpinfo\(\)"), "medium", "A phpinfo page is public", "It shows versions, paths and environment variables."),
        file("/server-status", page!("Apache Server Status"), "medium", "The Apache status page is public", "It shows addresses of visitors and the pages they read."),
        file("/actuator/env", plain_text!(r#""propertySources""#), "high", "Spring Boot settings are public", ""),
        file("/actuator/heapdump", |body| body[..body.len().min(40)].contains("JAVA PROFILE"), "critical", "A memory copy of the application is public", "It holds passwords and sessions."),
        file("/telescope/requests", page!("<title>Telescope"), "high", "Laravel Telescope is public", "It shows every request, with data and sessions."),
        file("/horizon/dashboard", page!("<title>(Horizon|Laravel Horizon)"), "high", "Laravel Horizon is public", "It shows jobs and their data."),
        file("/_ignition/health-check", plain_text!(r#""can_execute_commands"\s*:\s*true"#), "critical", "Laravel debug mode can run commands", "Attackers use this page to run code."),
        file("/_profiler/", page!("Symfony Profiler"), "high", "The Symfony profiler is public", "It shows requests, settings and secrets."),
        file("/.DS_Store", |body| body.starts_with("\0\0\0\u{1}Bud1"), "low", "A .DS_Store file is public", "It lists the names of files in the folder."),
        file("/composer.json", plain_text!(r#""require"\s*:"#), "low", "composer.json is public", "The web root is probably the project folder and not its \"public\" folder."),
    ];
    &ALL
}
pub fn api_pages() -> &'static [(&'static str, Test)] {
    static ALL: [(&str, Test); 5] = [
        ("/openapi.json", plain_text!(r#""openapi"\s*:"#)),
        ("/swagger.json", plain_text!(r#""swagger"\s*:"#)),
        ("/api/documentation", page!("swagger-ui", "i")),
        ("/docs/api", page!("stoplight|scramble|swagger-ui", "i")),
        ("/graphql?query=%7B__schema%7BqueryType%7Bname%7D%7D%7D", plain_text!(r#""__schema"\s*:\s*\{\s*"queryType""#)),
    ];
    &ALL
}

/// Programs that run a system. `open`: the page works without a sign-in. `edge`: devices that attackers go for first.
pub struct Product {
    pub name: &'static str,
    pub pattern: Re,
    pub open: bool,
    pub edge: bool,
}
pub fn products() -> &'static [Product] {
    static ALL: LazyLock<Vec<Product>> = LazyLock::new(|| {
        [
            ("phpMyAdmin", "<title>[^<]*phpMyAdmin", "i", false, false),
            ("Adminer", "<title>[^<]*Adminer", "i", false, false),
            ("pgAdmin", "<title>pgAdmin", "i", false, false),
            ("Grafana", "<title>Grafana|grafana-app", "i", false, false),
            ("Kibana", "<title>(Elastic|Kibana)|kbn-injected-metadata", "i", false, false),
            ("Jenkins", r"<title>[^<]*\[?Jenkins|x-jenkins", "i", false, false),
            ("Portainer", "<title>Portainer", "i", false, false),
            ("Prometheus", "<title>Prometheus", "i", true, false),
            ("Alertmanager", "<title>Alertmanager", "i", true, false),
            ("RabbitMQ", "<title>RabbitMQ Management", "i", false, false),
            ("Traefik", "<title>Traefik", "i", true, false),
            ("Argo CD", "<title>Argo CD", "i", false, false),
            ("GitLab", r#"<meta content="GitLab"|<title>[^<]*GitLab"#, "i", false, false),
            ("Gitea", r#"Powered by Gitea|content="Gitea"#, "i", false, false),
            ("Jupyter", "<title>(Jupyter|JupyterLab|Home Page - Select or create a notebook)", "i", false, false),
            ("Airflow", "<title>[^<]*Airflow", "i", false, false),
            ("MinIO", "<title>MinIO Console", "i", false, false),
            ("n8n", "<title>n8n", "i", false, false),
            ("Metabase", "<title>Metabase", "i", false, false),
            ("Uptime Kuma", "<title>Uptime Kuma", "i", false, false),
            ("Coolify", "<title>[^<]*Coolify", "i", false, false),
            ("Dokploy", "<title>[^<]*Dokploy", "i", false, false),
            ("Plesk", "<title>Plesk", "i", false, false),
            ("cPanel", "<title>(cPanel|WHM|Webmail) Login", "i", false, false),
            ("Webmin", "<title>Login to Webmin", "i", false, false),
            ("Proxmox", "<title>[^<]*Proxmox", "i", false, false),
            ("Rancher", "<title>Rancher", "i", false, false),
            ("Vault", r"<title>Vault<\/title>", "i", false, false),
            ("Consul", "<title>Consul", "i", true, false),
            ("Nextcloud", "<title>[^<]*Nextcloud", "i", false, false),
            ("WordPress admin", r#"<body class="login[^"]*wp-core-ui"#, "i", false, false),
            // AI servers. Many of them start without a sign-in.
            ("Ollama", r"\}Ollama is running\s*$", "i", true, false),
            ("Open WebUI", "<title>Open WebUI", "i", false, false),
            ("Langflow", "<title>Langflow", "i", true, false),
            ("Flowise", "<title>Flowise", "i", true, false),
            ("Dify", r"<title>[^<]*\bDify\b", "", false, false),
            ("ComfyUI", "<title>ComfyUI", "i", true, false),
            ("LiteLLM", "<title>LiteLLM", "i", false, false),
            ("LocalAI", "<title>LocalAI", "i", true, false),
            ("vLLM", r#"<title>[^<]*vLLM|"owned_by"\s*:\s*"vllm""#, "i", true, false),
            ("Gradio", r"window\.gradio_config|<gradio-app", "i", true, false),
            ("Ivanti Connect Secure", r"\/dana-na\/", "i", false, true),
            ("Citrix Gateway", "<title>Citrix Gateway|_ctxstxt_NetscalerAAA", "i", false, true),
            ("FortiGate", r"\/remote\/login|<title>FortiGate", "i", false, true),
            ("GlobalProtect", r"global-protect\/login", "i", false, true),
            ("SonicWall", "<title>[^<]*SonicWall", "i", false, true),
            ("Outlook Web App", r"<title>Outlook<\/title>[\s\S]*owa", "i", false, true),
            ("Roundcube", "<title>[^<]*Roundcube", "i", false, false),
        ]
        .into_iter()
        .map(|(name, pattern, flags, open, edge)| Product { name, pattern: Re::new(pattern, flags), open, edge })
        .collect()
    });
    &ALL
}
pub fn ports() -> V {
    obj! { "21": "FTP", "22": "SSH", "23": "Telnet", "25": "mail", "80": "web", "443": "web", "445": "Windows file sharing", "1433": "SQL Server", "2375": "Docker", "2379": "etcd", "3000": "a development server", "3306": "MySQL", "3389": "Remote Desktop", "4000": "LiteLLM or a development server", "5432": "PostgreSQL", "5601": "Kibana", "5672": "RabbitMQ", "5678": "n8n", "5900": "VNC", "5984": "CouchDB", "6379": "Redis", "6443": "Kubernetes", "7860": "Gradio or Langflow", "8000": "a development server", "8080": "a second web server", "8188": "ComfyUI", "8443": "a second web server", "8888": "Jupyter or a panel", "9000": "PHP-FPM or a panel", "9090": "Prometheus or a panel", "9200": "Elasticsearch", "10250": "Kubernetes", "11211": "memcached", "11434": "Ollama", "15672": "RabbitMQ", "27017": "MongoDB" }
}
pub fn bad_ports() -> V {
    obj! { "21": "medium", "23": "high", "445": "critical", "1433": "high", "2375": "critical", "2379": "critical", "3000": "medium", "3306": "high", "3389": "high", "4000": "medium", "5432": "high", "5601": "high", "5672": "medium", "5678": "medium", "5900": "high", "5984": "high", "6379": "critical", "6443": "medium", "7860": "high", "8000": "medium", "8188": "high", "8888": "medium", "9000": "medium", "9090": "medium", "9200": "critical", "10250": "high", "11211": "critical", "11434": "high", "15672": "medium", "27017": "critical" }
}
/// The name of a network that answers for the server, and how to see it in the headers.
pub type Edge = (&'static str, fn(&V) -> bool);
pub fn edges() -> &'static [Edge] {
    fn server(headers: &V, pattern: &Re) -> bool {
        pattern.test(headers.get("server").text_or_empty())
    }
    &[
        ("Cloudflare", |headers| server(headers, re!("cloudflare", "i")) || headers.get("cf-ray").truthy()),
        ("CloudFront", |headers| headers.get("x-amz-cf-id").truthy()),
        ("Fastly", |headers| re!("cache-.*-[A-Z]{3}").test(headers.get("x-served-by").text_or_empty())),
        ("Akamai", |headers| server(headers, re!("AkamaiGHost", "i"))),
        ("Vercel", |headers| server(headers, re!("vercel", "i"))),
        ("Netlify", |headers| server(headers, re!("netlify", "i"))),
        ("bunny.net", |headers| server(headers, re!("bunnycdn", "i"))),
    ]
}

/// Keys that are secret, as `(title, pattern)`. Some keys are made for the browser (Google, Firebase, anonymous tokens), so those are not here.
pub fn browser_secrets() -> Vec<(&'static str, &'static Re)> {
    token_formats().iter().filter(|(id, _)| !["google-api-key", "jwt"].contains(id)).map(|(id, pattern)| (title(id), pattern)).collect()
}
fn title(id: &'static str) -> &'static str {
    match id {
        "aws-access-key" => "AWS access key id",
        "github-token" => "GitHub token",
        "gitlab-token" => "GitLab token",
        "slack-token" => "Slack token",
        "stripe-live-key" => "Stripe live secret key",
        "anthropic-key" => "Anthropic API key",
        "openai-key" => "OpenAI API key",
        "private-key" => "Private key block",
        other => other,
    }
}
/// None only when the list of token formats has no such format.
pub fn jwt() -> Option<&'static Re> {
    token_formats().iter().find(|(id, _)| *id == "jwt").map(|(_, pattern)| pattern)
}

/// Suppliers that a DNS record or a package gives away: `[pattern, name, extra words]`. The patterns are texts for `Re::parse(pattern, "")`.
pub fn suppliers() -> V {
    obj! {
        "mx": arr![
            arr![r"google(mail)?\.com$", "Google Workspace", arr!["Google Workspace", "Gmail"]],
            arr![r"outlook\.com$", "Microsoft 365", arr!["Microsoft 365", "Entra", "Exchange Online"]],
            arr!["zoho", "Zoho"],
            arr![r"protonmail|proton\.ch", "Proton"],
            arr![r"messagingengine\.com$", "Fastmail"],
            arr!["mailgun", "Mailgun"],
            arr![r"icloud\.com$", "iCloud Mail"],
            arr!["improvmx", "ImprovMX"],
            arr![r"mx\.cloudflare\.net$", "Cloudflare"],
        ],
        "spf": arr![
            arr![r"_spf\.google\.com", "Google Workspace", arr!["Google Workspace", "Gmail"]],
            arr![r"spf\.protection\.outlook", "Microsoft 365", arr!["Microsoft 365", "Entra", "Exchange Online"]],
            arr!["amazonses", "Amazon SES", arr!["Amazon SES", "AWS"]],
            arr!["sendgrid", "SendGrid", arr!["SendGrid", "Twilio"]],
            arr!["mailgun", "Mailgun"],
            arr![r"mtasv\.net", "Postmark"],
            arr![r"servers\.mcsv|mandrill", "Mailchimp"],
            arr!["zendesk", "Zendesk"],
            arr!["salesforce", "Salesforce"],
            arr!["hubspot", "HubSpot"],
            arr!["helpscout", "Help Scout"],
            arr!["brevo|sendinblue", "Brevo"],
            arr!["resend", "Resend"],
            arr!["freshdesk|freshemail", "Freshworks"],
            arr!["atlassian", "Atlassian", arr!["Atlassian", "Jira", "Confluence"]],
            arr!["intercom", "Intercom"],
            arr!["zoho", "Zoho"],
        ],
        "ns": arr![
            arr![r"cloudflare\.com$", "Cloudflare"],
            arr!["awsdns", "Amazon Web Services", arr!["AWS", "Amazon Web Services"]],
            arr![r"hetzner|your-server\.de|first-ns\.de|second-ns", "Hetzner"],
            arr![r"domaincontrol\.com$", "GoDaddy"],
            arr![r"registrar-servers\.com$", "Namecheap"],
            arr!["digitalocean", "DigitalOcean"],
            arr!["vercel-dns", "Vercel"],
            arr!["azure-dns", "Microsoft Azure", arr!["Azure"]],
            arr![r"googledomains|google\.com$", "Google Cloud", arr!["Google Cloud"]],
            arr!["ovh", "OVHcloud", arr!["OVHcloud", "OVH"]],
            arr!["gandi", "Gandi"],
        ],
        "cname": arr![
            arr!["vercel", "Vercel"],
            arr!["netlify", "Netlify"],
            arr!["herokudns|herokuapp", "Heroku"],
            arr![r"cloudfront|amazonaws|elb\.", "Amazon Web Services", arr!["AWS", "Amazon Web Services"]],
            arr![r"azure|windows\.net", "Microsoft Azure", arr!["Azure"]],
            arr![r"github\.io", "GitHub"],
            arr!["myshopify", "Shopify"],
            arr!["zendesk", "Zendesk"],
            arr!["intercom", "Intercom"],
            arr!["webflow", "Webflow"],
            arr!["statuspage", "Atlassian", arr!["Atlassian", "Jira", "Confluence"]],
            arr!["hubspot", "HubSpot"],
            arr!["fastly", "Fastly"],
            arr![r"b-cdn\.net", "bunny.net"],
            arr![r"pages\.dev|workers\.dev", "Cloudflare"],
            arr![r"mtasv\.net", "Postmark"],
            arr!["sendgrid", "SendGrid", arr!["SendGrid", "Twilio"]],
        ],
        "packages": arr![
            arr![r"^(stripe|stripe\/stripe-php|@stripe\/.+)$", "Stripe"],
            arr![r"^laravel\/cashier", "Stripe"],
            arr![r"^(@aws-sdk\/.+|aws-sdk|aws\/aws-sdk-php|boto3)$", "Amazon Web Services", arr!["AWS", "Amazon Web Services"]],
            arr![r"^(openai|openai-php\/.+)$", "OpenAI"],
            arr![r"^@anthropic-ai\/|^anthropic$", "Anthropic"],
            arr![r"^(@sentry\/.+|sentry\/.+|sentry-sdk)$", "Sentry"],
            arr![r"^(@paddle\/.+|paddlehq\/.+|laravel\/cashier-paddle)$", "Paddle"],
            arr![r"^(twilio|twilio\/sdk|@sendgrid\/.+|sendgrid\/.+)$", "Twilio", arr!["Twilio", "SendGrid"]],
            arr![r"^(postmark|wildbit\/.+|symfony\/postmark-mailer)$", "Postmark"],
            arr![r"^(resend|resend\/.+)$", "Resend"],
            arr![r"^(@supabase\/.+)$", "Supabase"],
            arr![r"^firebase(-admin)?$|^kreait\/", "Firebase"],
            arr![r"^(@auth0\/.+|auth0.*)$", "Auth0", arr!["Auth0", "Okta"]],
            arr![r"^@clerk\/", "Clerk"],
            arr![r"^@datadog\/|^dd-trace$", "Datadog"],
            arr![r"^(algoliasearch|algolia\/.+)$", "Algolia"],
            arr![r"^pusher(-js)?$|^pusher\/", "Pusher"],
            arr!["^(mixpanel.*)$", "Mixpanel"],
            arr!["^posthog", "PostHog"],
            arr![r"^@slack\/", "Slack"],
            arr![r"^(@octokit\/.+|octokit)$", "GitHub"],
        ],
    }
}
