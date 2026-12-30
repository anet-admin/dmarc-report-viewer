use crate::insights::SenderList;
use clap::{Parser, ValueEnum};
use cron::Schedule;
use std::net::SocketAddr;
use std::path::PathBuf;
use tracing::{Level, info, warn};

pub const HTTP_DEFAULT_PORT: u16 = 8080;
pub const HTTP_DEFAULT_BINDING: &str = "0.0.0.0";

#[derive(Parser, Clone)]
#[command(version, about, long_about = None)]
pub struct Configuration {
    /// Mail source used to fetch DMARC and SMTP TLS reports.
    #[arg(long, env, default_value = "imap")]
    pub mail_source: MailSource,

    /// Host name or domain of the IMAP server with the DMARC reports inbox
    #[arg(long, env)]
    pub imap_host: Option<String>,

    /// User name of the IMAP inbox with the DMARC reports
    #[arg(long, env)]
    pub imap_user: Option<String>,

    /// Password of the IMAP inbox with the DMARC reports
    #[arg(long, env)]
    pub imap_password: Option<String>,

    /// TLS encrypted port of the IMAP server
    #[arg(long, env, default_value_t = 993)]
    pub imap_port: u16,

    /// Enable STARTTLS mode for IMAP client (IMAP port should be set to 143)
    #[arg(long, env, conflicts_with = "imap_disable_tls")]
    pub imap_starttls: bool,

    /// Optional path to additional TLS root certificates used to creating the IMAP TLS connections.
    /// The default set is a compiled-in copy of the root certificates trusted by Mozilla.
    /// The path should point to a PEM file with one or more X.509 certificates.
    #[arg(long, env)]
    pub imap_tls_ca_certs: Option<PathBuf>,

    /// Will the disable TLS encryption for the IMAP connection (IMAP port should be set to 143).
    /// Not recommended. NEVER use this for a remote IMAP server over a network!
    /// This is ONLY intended for connecting to IMAP servers or proxies on the same machine!
    #[arg(long, env, conflicts_with = "imap_starttls")]
    pub imap_disable_tls: bool,

    /// IMAP folder, will be used to look for all kinds of reports (DMARC and SMTP TLS).
    /// Will be only used if the dedicated folders for TLS and DMARC are not set!
    /// See IMAP folder depth setting when you also want to scan sub-folders for mails.
    #[arg(long, env, default_value = "INBOX")]
    pub imap_folder: String,

    /// Optional IMAP folder (will be only checked for DMARC reports).
    /// Will disable the normal default folder when set.
    /// See IMAP folder depth setting when you also want to scan sub-folders for mails.
    #[arg(long, env)]
    pub imap_folder_dmarc: Option<String>,

    /// Optional IMAP folder (will be only checked for SMTP TLS reports)
    /// Will disable the normal default folder when set.
    /// See IMAP folder depth setting when you also want to scan sub-folders for mails.
    #[arg(long, env)]
    pub imap_folder_tls: Option<String>,

    /// Maximum depth for recursive scanning of IMAP folders.
    /// The default value 0 disables recursive scanning and ignores all sub-folders.
    /// A depth of 1 will additionally scan the direct sub-folders of the configured folders,
    /// a depth of 2 will also include their sub-folders, etc.
    /// Applies to the single default IMAP folder as well as the dedicated DMARC and TLS folders.
    #[arg(long, env, default_value_t = 0)]
    pub imap_folder_depth: usize,

    /// Method of requesting the mail body from the IMAP server.
    /// The default should work for most IMAP servers.
    /// Only try other values if you have issues with missing mail bodies.
    #[arg(long, env, default_value = "default")]
    pub imap_body_request: ImapBodyRequest,

    /// TCP connection timeout for IMAP server in seconds
    #[arg(long, env, default_value_t = 10)]
    pub imap_timeout: u64,

    /// Number of mails downloaded in one chunk, must be bigger than 0.
    /// The default value should work for most IMAP servers.
    /// Try lower values in case of warnings like "Unable to fetch some mails from chunk"!
    #[arg(long, env, default_value_t = 1000)]
    pub imap_chunk_size: usize,

    /// Interval between checking for new reports in IMAP inbox in seconds
    #[arg(long, env, default_value_t = 1800)]
    pub imap_check_interval: u64,

    /// Schedule for checking the IMAP inbox.
    /// Specified as cron expression string (in Local time).
    /// Will replace and override the IMAP check interval if specified.
    /// Columns: sec, min, hour, day of month, month, day of week, year.
    /// When running the official Docker image the local time zone will be UTC.
    /// To change this, set the `TZ` ENV var. Since the image comes without
    /// time zone data, you also need to mount the host folder
    /// `/usr/share/zoneinfo` into the container.
    #[arg(long, env)]
    pub imap_check_schedule: Option<Schedule>,

    /// Microsoft Graph authentication mode.
    #[arg(long, env, default_value = "managed-identity")]
    pub graph_auth_mode: GraphAuthMode,

    /// Entra ID tenant ID used for Microsoft Graph client-secret authentication.
    #[arg(long, env)]
    pub graph_tenant_id: Option<String>,

    /// Client/application ID used for Microsoft Graph authentication.
    /// For managed identity this is optional and selects a user-assigned identity when set.
    #[arg(long, env)]
    pub graph_client_id: Option<String>,

    /// Client secret used for Microsoft Graph client-secret authentication.
    #[arg(long, env)]
    pub graph_client_secret: Option<String>,

    /// Mailbox user principal name or ID to read with Microsoft Graph.
    #[arg(long, env)]
    pub graph_mailbox: Option<String>,

    /// Microsoft Graph mail folder, used to look for all kinds of reports.
    /// Will be only used if the dedicated folders for TLS and DMARC are not set!
    #[arg(long, env, default_value = "inbox")]
    pub graph_folder: String,

    /// Optional Microsoft Graph mail folder used only for DMARC reports.
    /// Will disable the normal default folder when set.
    #[arg(long, env)]
    pub graph_folder_dmarc: Option<String>,

    /// Optional Microsoft Graph mail folder used only for SMTP TLS reports.
    /// Will disable the normal default folder when set.
    #[arg(long, env)]
    pub graph_folder_tls: Option<String>,

    /// Authentication mode used to protect the Web UI.
    #[arg(long, env, default_value = "basic")]
    pub web_auth_mode: WebAuthMode,

    /// Embedded HTTP server port for web UI.
    /// Needs to be bigger than 0 because for 0 a random port will be used!
    #[arg(long, env, default_value_t = HTTP_DEFAULT_PORT)]
    pub http_server_port: u16,

    /// Embedded HTTP server binding for web UI.
    /// Needs to be a valid IPv4 or IPv6 address.
    /// The default will bind to all IPv4 IPs of the host.
    /// Use `[::]` to bind to all IPV6 IPs of the host.
    /// Use `127.0.0.1` (IPv4) or `[::1]` (IPv6) to make the server only available on localhost!
    #[arg(long, env, default_value = HTTP_DEFAULT_BINDING)]
    pub http_server_binding: String,

    /// Username for the HTTP server basic auth login
    #[arg(long, env, default_value = "dmarc")]
    pub http_server_user: String,

    /// Password for the HTTP server basic auth login.
    /// Use empty string to disable (not recommended).
    #[arg(long, env)]
    pub http_server_password: Option<String>,

    /// Entra ID tenant ID used for Web UI sign-in.
    #[arg(long, env)]
    pub entra_tenant_id: Option<String>,

    /// Entra ID client/application ID used for Web UI sign-in.
    #[arg(long, env)]
    pub entra_client_id: Option<String>,

    /// Entra ID client secret used for Web UI sign-in.
    #[arg(long, env)]
    pub entra_client_secret: Option<String>,

    /// Redirect URI registered for the Entra ID Web UI app.
    #[arg(long, env)]
    pub entra_redirect_uri: Option<String>,

    /// Secret used to sign Web UI authentication cookies.
    #[arg(long, env)]
    pub entra_session_secret: Option<String>,

    /// Optional comma-separated Entra app roles required to access the Web UI.
    #[arg(long, env)]
    pub entra_required_roles: Option<String>,

    /// Optional tenant ID that ID tokens must contain. Defaults to ENTRA_TENANT_ID.
    #[arg(long, env)]
    pub entra_allowed_tenant_id: Option<String>,

    /// Allow Entra auth cookies over plain HTTP.
    /// Intended for local development only.
    #[arg(long, env)]
    pub entra_allow_insecure_http: bool,

    /// Enable automatic HTTPS encryption using Let's Encrypt certificates.
    /// This will replace the HTTP protocol on the configured HTTP port with HTTPS.
    /// There is no second separate port for HTTPS!
    /// This uses the TLS-ALPN-01 challenge and therefore the public HTTPS port MUST be 443!
    #[arg(
        long,
        env,
        requires = "https_auto_cert_domain",
        requires = "https_auto_cert_mail",
        requires = "https_auto_cert_cache"
    )]
    pub https_auto_cert: bool,

    /// Contact E-Mail address, required for automatic HTTPS
    #[arg(long, env)]
    pub https_auto_cert_mail: Option<String>,

    /// Certificate caching directory, required for automatic HTTPS
    #[arg(long, env)]
    pub https_auto_cert_cache: Option<PathBuf>,

    /// HTTPS server domain, required for automatic HTTPS
    #[arg(long, env)]
    pub https_auto_cert_domain: Option<String>,

    /// Log level (trace, debug, info, warn, error)
    #[arg(long, env, default_value_t = Level::INFO)]
    pub log_level: Level,

    /// Disable duplicate report filtering.
    /// By default all DMARC and SMTP TLS reports are filtered for duplicates by report ID.
    /// This flag can be used to turn off the duplicate filter.
    #[arg(long, env)]
    pub disable_duplicate_filter: bool,

    /// Maximum mail size in bytes, anything bigger will be ignored and not parsed
    #[arg(long, env, default_value_t = 1000 * 1000 * 1)]
    pub max_mail_size: usize,

    /// Maximum uncompressed file size for mail attachments.
    /// The DMARC XML and SMTP TLS JSON report files are often compressed and their
    /// maximum uncompressed size needs to be limited to avoid compression bomb attacks.
    #[arg(long, env, default_value_t = 1000 * 1000 * 20)]
    pub max_uncompressed_size: usize,

    /// URL for optional web hook that is called via HTTP when a new mail is detected.
    /// Please note that this app does not have a persistent store for already known mails.
    /// When the application starts, all existing mails in the IMAP account are considered known.
    /// Only the subsequent updates that occur while the app is running will be able to detect new mails.
    /// The default HTTP method used is `POST`. You can change the method using another setting.
    /// The URL also supports template parameters that will be automatically replaced.
    /// Template parameters will be URL-encoded to avoid issues with any special characters.
    /// Please see the documentation of the optional hook body for a complete list of supported values.
    /// Example value: https://myserver.org:4443/api/my_endpoint?dmarc=[dmarc_reports]&sender=[sender]
    #[arg(long, env)]
    pub mail_web_hook_url: Option<String>,

    /// HTTP method (also known as HTTP verb) used for calling the web hook for new mails.
    /// Example values: POST, PUT, PATCH, etc.
    #[arg(long, env, default_value = "POST")]
    pub mail_web_hook_method: String,

    /// Optional custom HTTP headers used to for the outgoing web hook requests for new mails.
    /// You should specify them using a JSON object with the header name as key and the value for the content.
    /// Example value: `{"content-type": "application/json", "api-key": "my secret API key"}`
    #[arg(long, env)]
    pub mail_web_hook_headers: Option<String>,

    /// Optional custom HTTP body used to for the outgoing web hook requests for new mails.
    /// Should be an valid UTF8 or ASCII string.
    /// The body supports the following template parameters that will be replaced automatically:
    /// `[id]` ID of the mail used internally and by the web interface,
    /// `[uid]` Mail UID provided by IMAP server,
    /// `[sender]` Sender of the mail,
    /// `[subject]` Subject of the mail,
    /// `[folder]` IMAP folder of the mail,
    /// `[account]` IMAP account that received the mail,
    /// `[dmarc_reports]` Number of DMARC reports in the mail,
    /// `[tls_reports]` Number of SMTP TLS Reports in the mail
    #[arg(long, env)]
    pub mail_web_hook_body: Option<String>,

    /// Optional list of own senders, separated by comma.
    /// Failed mails from these senders are always listed as something that needs to be fixed.
    /// Supports IPs and domains (including sub-domains) that passed SPF or DKIM.
    /// Example: `newsletter.example,192.0.2.1`
    #[arg(long, env, value_delimiter = ',')]
    pub known_senders: Vec<String>,

    /// Optional list of senders, separated by comma, whose failed mails can be ignored.
    /// Uses the same format as the list of known senders.
    #[arg(long, env, value_delimiter = ',')]
    pub ignored_senders: Vec<String>,

    /// DNS server address for resolving IPs to hostnames.
    /// Default is 1.1.1.1:53, which is the public Cloudflare DNS server.
    /// Do not forget to add the suffix with the port using a colon.
    #[arg(long, env, default_value = "1.1.1.1:53")]
    pub dns_server: SocketAddr,

    /// Timeout value for DNS queries in milliseconds.
    #[arg(long, env, default_value_t = 5000)]
    pub dns_timeout: u64,
}

impl Configuration {
    pub fn new() -> Self {
        let config = Configuration::parse();
        if let Err(err) = config.validate() {
            eprintln!("Invalid configuration: {err}");
            std::process::exit(2);
        }
        config
    }

    pub fn log(&self) {
        info!("Log Level: {}", self.log_level);

        info!("Mail Source: {:?}", self.mail_source);
        info!("IMAP Host: {:?}", self.imap_host);
        info!("IMAP Port: {}", self.imap_port);
        info!("IMAP STARTTLS: {}", self.imap_starttls);
        info!("IMAP TLS CA Certificate File: {:?}", self.imap_tls_ca_certs);
        info!("IMAP TLS Disabled: {}", self.imap_disable_tls);
        info!("IMAP User: {:?}", self.imap_user);
        info!("IMAP Folder: {}", self.imap_folder);
        info!("IMAP DMARC Folder: {:?}", self.imap_folder_dmarc);
        info!("IMAP TLS Folder: {:?}", self.imap_folder_tls);
        info!("IMAP Folder Depth: {}", self.imap_folder_depth);
        info!("IMAP Check Interval: {} seconds", self.imap_check_interval);
        info!(
            "IMAP Schedule: {}",
            self.imap_check_schedule
                .as_ref()
                .map(|s| s.source().to_string())
                .unwrap_or(String::from("None"))
        );
        info!("IMAP Body Request: {:?}", self.imap_body_request);
        info!("IMAP Chunk Size: {}", self.imap_chunk_size);
        info!("IMAP Timeout: {}", self.imap_timeout);

        info!("Graph Auth Mode: {:?}", self.graph_auth_mode);
        info!(
            "Graph Tenant ID: {}",
            if self.graph_tenant_id.is_some() {
                "Set"
            } else {
                "None"
            }
        );
        info!(
            "Graph Client ID: {}",
            if self.graph_client_id.is_some() {
                "Set"
            } else {
                "None"
            }
        );
        info!(
            "Graph Client Secret: {}",
            if self.graph_client_secret.is_some() {
                "Hidden"
            } else {
                "None"
            }
        );
        info!("Graph Mailbox: {:?}", self.graph_mailbox);
        info!("Graph Folder: {}", self.graph_folder);
        info!("Graph DMARC Folder: {:?}", self.graph_folder_dmarc);
        info!("Graph TLS Folder: {:?}", self.graph_folder_tls);

        info!("Web Auth Mode: {:?}", self.web_auth_mode);
        info!("HTTP Binding: {}", self.http_server_binding);
        info!("HTTP Port: {}", self.http_server_port);
        info!("HTTP User: {}", self.http_server_user);
        info!(
            "HTTP Password: {}",
            if self.http_server_password.is_some() {
                "Hidden"
            } else {
                "None"
            }
        );
        info!(
            "Entra Tenant ID: {}",
            if self.entra_tenant_id.is_some() {
                "Set"
            } else {
                "None"
            }
        );
        info!(
            "Entra Client ID: {}",
            if self.entra_client_id.is_some() {
                "Set"
            } else {
                "None"
            }
        );
        info!(
            "Entra Client Secret: {}",
            if self.entra_client_secret.is_some() {
                "Hidden"
            } else {
                "None"
            }
        );
        info!("Entra Redirect URI: {:?}", self.entra_redirect_uri);
        info!(
            "Entra Session Secret: {}",
            if self.entra_session_secret.is_some() {
                "Hidden"
            } else {
                "None"
            }
        );
        info!("Entra Required Roles: {:?}", self.entra_required_roles);
        info!(
            "Entra Allowed Tenant ID: {:?}",
            self.entra_allowed_tenant_id
        );
        info!(
            "Entra Allow Insecure HTTP: {}",
            self.entra_allow_insecure_http
        );

        info!("HTTPS Cert. Enabled: {}", self.https_auto_cert);
        info!("HTTPS Cert. Domain: {:?}", self.https_auto_cert_domain);
        info!("HTTPS Cert. Mail: {:?}", self.https_auto_cert_mail);
        info!("HTTPS Cert. Cache Dir: {:?}", self.https_auto_cert_cache);

        info!(
            "Disable Duplicate Filter: {}",
            self.disable_duplicate_filter
        );

        info!("Maximum Mail Body Size: {} bytes", self.max_mail_size);

        info!("Mail Web Hook URL: {:?}", self.mail_web_hook_url);
        info!("Mail Web Hook Method: {}", self.mail_web_hook_method);
        info!(
            "Mail Web Hook Headers: {}",
            if self.mail_web_hook_headers.is_some() {
                "***"
            } else {
                "None"
            }
        );
        info!(
            "Mail Web Hook Body: {}",
            if self.mail_web_hook_body.is_some() {
                "***"
            } else {
                "None"
            }
        );
        info!("Known Senders: {:?}", self.known_senders);
        info!("Ignored Senders: {:?}", self.ignored_senders);
        for entry in self.known_senders.iter().chain(&self.ignored_senders) {
            if !entry.trim().is_empty() && !SenderList::is_valid_entry(entry) {
                warn!("Sender '{entry}' is neither an IP nor a domain and will not be used");
            }
        }
        info!("DNS Server: {}", self.dns_server);
        info!("DNS Timeout: {}", self.dns_timeout);
    }

    fn validate(&self) -> Result<(), String> {
        match self.mail_source {
            MailSource::Imap => {
                required("IMAP_HOST", &self.imap_host)?;
                required("IMAP_USER", &self.imap_user)?;
                required("IMAP_PASSWORD", &self.imap_password)?;
            }
            MailSource::Graph => {
                required("GRAPH_MAILBOX", &self.graph_mailbox)?;
                match self.graph_auth_mode {
                    GraphAuthMode::ManagedIdentity => {}
                    GraphAuthMode::ClientSecret => {
                        required("GRAPH_TENANT_ID", &self.graph_tenant_id)?;
                        required("GRAPH_CLIENT_ID", &self.graph_client_id)?;
                        required("GRAPH_CLIENT_SECRET", &self.graph_client_secret)?;
                    }
                }
            }
        }
        if self.web_auth_mode == WebAuthMode::Entra {
            required("ENTRA_TENANT_ID", &self.entra_tenant_id)?;
            required("ENTRA_CLIENT_ID", &self.entra_client_id)?;
            required("ENTRA_CLIENT_SECRET", &self.entra_client_secret)?;
            required("ENTRA_REDIRECT_URI", &self.entra_redirect_uri)?;
            required("ENTRA_SESSION_SECRET", &self.entra_session_secret)?;
            let redirect_uri = self.entra_redirect_uri.as_ref().expect("validated");
            if redirect_uri.starts_with("http://") && !self.entra_allow_insecure_http {
                return Err(String::from(
                    "ENTRA_ALLOW_INSECURE_HTTP=true is required when ENTRA_REDIRECT_URI uses plain HTTP",
                ));
            }
            let secret = self.entra_session_secret.as_ref().expect("validated");
            if secret.len() < 32 {
                return Err(String::from(
                    "ENTRA_SESSION_SECRET must be at least 32 characters",
                ));
            }
        }
        if self.web_auth_mode == WebAuthMode::Basic {
            // An empty password is allowed and disables the authentication,
            // but this needs to be an explicit decision by the user!
            if self.http_server_password.is_none() {
                return Err(String::from(
                    "HTTP_SERVER_PASSWORD is required (use an empty string to disable authentication)",
                ));
            }
        }
        Ok(())
    }
}

fn required(name: &str, value: &Option<String>) -> Result<(), String> {
    if value.as_ref().is_some_and(|v| !v.is_empty()) {
        Ok(())
    } else {
        Err(format!("{name} is required"))
    }
}

#[derive(Clone, ValueEnum, Debug, Default)]
pub enum ImapBodyRequest {
    /// RFC822 and BODY[]
    #[default]
    Default,
    /// RFC822
    Rfc822,
    /// BODY[]
    Body,
}

impl ImapBodyRequest {
    pub fn to_request_string(&self) -> String {
        match &self {
            ImapBodyRequest::Default => String::from("RFC822 BODY[]"),
            ImapBodyRequest::Rfc822 => String::from("RFC822"),
            ImapBodyRequest::Body => String::from("BODY[]"),
        }
    }
}

#[derive(Clone, Copy, ValueEnum, Debug, Default)]
pub enum MailSource {
    #[default]
    Imap,
    Graph,
}

#[derive(Clone, Copy, ValueEnum, Debug, Default)]
pub enum GraphAuthMode {
    #[default]
    ManagedIdentity,
    ClientSecret,
}

#[derive(Clone, Copy, ValueEnum, Debug, Default, PartialEq, Eq)]
pub enum WebAuthMode {
    #[default]
    Basic,
    Entra,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn validate(extra_args: &[&str]) -> Result<(), String> {
        let mut args = vec!["app", "--imap-host=h", "--imap-user=u", "--imap-password=p"];
        args.extend(extra_args);
        Configuration::try_parse_from(args).unwrap().validate()
    }

    #[test]
    fn basic_auth_password() {
        assert!(validate(&[]).is_err());
        assert!(validate(&["--http-server-password=secret"]).is_ok());

        // Explicit empty password disables basic auth
        assert!(validate(&["--http-server-password="]).is_ok());
    }
}
