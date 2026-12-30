//! Sorts the senders found in DMARC reports by what should be done about them.
//!
//! Only evidence that was verified by the receiver of a mail is used to judge a sender:
//! the IP and the domains that passed SPF or DKIM. Host names from reverse DNS lookups
//! are controlled by the owner of an IP and must never influence the result!

use crate::dmarc::{
    DispositionType, DkimResultType, DmarcResultType, PolicyOverrideType, RecordType, Report,
    SpfResultType,
};
use serde::Serialize;
use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;

/// Domains where every customer has an own sub-domain.
/// Different sub-domains must not be treated as the same sender!
const SHARED_DOMAINS: &[&str] = &["onmicrosoft.com", "gappssmtp.com"];

/// Number of days that need to be covered by reports to judge a domain
const MIN_DAYS: u64 = 14;

/// Maximum number of IPs that are listed for a sender
const MAX_LISTED_IPS: usize = 10;

#[derive(Serialize, Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    /// Looks like an own sender that is not set up correctly
    Fix,
    /// Unknown sender that might be an own service
    Check,
    /// Nothing links the sender to the domain
    Fake,
    /// Failures that are expected, for example caused by forwarding
    Harmless,
    /// Passed DMARC
    Healthy,
    /// Failed DMARC but was configured to be ignored
    Ignored,
}

#[derive(Serialize, Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    /// Failed, but the sender is configured as known sender
    MarkedAsKnown,
    /// SPF or DKIM passed for the own domain but was not accepted by DMARC
    OwnDomainNotAccepted,
    /// Failed, but other mails from the same server passed SPF for the domain
    KnownServer,
    /// Failed, but other mails from the same service passed DMARC for the domain
    KnownService,
    /// Failed, but SPF or DKIM passed for a different and unknown domain
    OtherDomain,
    /// Failed and there is no valid SPF or DKIM result for any domain
    NotAuthenticated,
    /// Failed and the receiver identified it as forwarded mail
    ReportedAsForwarded,
    /// Failed because the receiver had temporary DNS issues
    TemporaryError,
    /// Failed because a known signature was broken on its way
    BrokenSignature,
    /// Passed thanks to DKIM, only SPF failed
    OnlySpfFailed,
    /// Passed
    Passed,
    /// Failed, but the sender is configured to be ignored
    MarkedAsIgnored,
}

impl Reason {
    fn category(self) -> Category {
        match self {
            Self::MarkedAsKnown
            | Self::OwnDomainNotAccepted
            | Self::KnownServer
            | Self::KnownService => Category::Fix,
            Self::OtherDomain => Category::Check,
            Self::NotAuthenticated => Category::Fake,
            Self::ReportedAsForwarded
            | Self::TemporaryError
            | Self::BrokenSignature
            | Self::OnlySpfFailed => Category::Harmless,
            Self::Passed => Category::Healthy,
            Self::MarkedAsIgnored => Category::Ignored,
        }
    }
}

/// Describes where the name of a sender is coming from
#[derive(Serialize, Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum NameSource {
    /// Domain that passed SPF or DKIM
    Verified,
    /// Unverified host name from reverse DNS lookup
    Dns,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum SenderId {
    Name(String, NameSource),
    Ip(IpAddr),
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct SenderKey {
    domain: String,
    reason: Reason,
    id: SenderId,
}

#[derive(Debug, Default)]
struct SenderStats {
    delivered: usize,
    quarantined: usize,
    rejected: usize,
    first_seen: u64,
    last_seen: u64,
    ips: HashMap<IpAddr, usize>,
}

impl SenderStats {
    fn merge(&mut self, other: SenderStats) {
        if self.ips.is_empty() {
            *self = other;
            return;
        }
        self.delivered = self.delivered.saturating_add(other.delivered);
        self.quarantined = self.quarantined.saturating_add(other.quarantined);
        self.rejected = self.rejected.saturating_add(other.rejected);
        self.first_seen = self.first_seen.min(other.first_seen);
        self.last_seen = self.last_seen.max(other.last_seen);
        for (ip, count) in other.ips {
            let entry = self.ips.entry(ip).or_default();
            *entry = entry.saturating_add(count);
        }
    }

    fn count(&self) -> usize {
        self.delivered
            .saturating_add(self.quarantined)
            .saturating_add(self.rejected)
    }
}

#[derive(Serialize, Debug)]
pub struct Sender {
    /// Domain from the DMARC reports that was used by the sender
    pub domain: String,
    pub category: Category,
    pub reason: Reason,
    /// Name of the sender, None if only the IP is known
    pub name: Option<String>,
    pub name_source: Option<NameSource>,
    /// Number of mails
    pub count: usize,
    /// Number of mails without any DMARC action
    pub delivered: usize,
    pub quarantined: usize,
    pub rejected: usize,
    /// Unix timestamp with begin of the first report
    pub first_seen: u64,
    /// Unix timestamp with end of the last report
    pub last_seen: u64,
    /// IPs with the most mails
    pub ips: Vec<IpAddr>,
    /// Number of all IPs
    pub ip_count: usize,
}

#[derive(Serialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// The strictest policy is already active
    Enforced,
    /// The next stricter policy can be used
    Ready,
    /// There are own senders that need to be fixed first
    Fix,
    /// There are unknown senders that need to be checked first
    Check,
    /// The domain seems to be not used for sending mails
    Unused,
    /// The reports do not cover enough days
    NotEnoughData,
}

#[derive(Serialize, Debug)]
pub struct DomainStatus {
    pub domain: String,
    pub verdict: Verdict,
    /// Current policy from the latest report
    pub policy: &'static str,
    /// Current policy for sub-domains, None if its the same policy
    pub subdomain_policy: Option<&'static str>,
    /// Percentage of mails the policy is applied to
    pub percentage: u8,
    /// Next policy that should be used, None if there is nothing to improve
    pub next_policy: Option<&'static str>,
    /// Number of days covered by reports
    pub days: u64,
    /// Number of mails that passed DMARC
    pub passed: usize,
    /// Number of failed mails for each category
    pub fix: usize,
    pub check: usize,
    pub fake: usize,
    pub harmless: usize,
    pub ignored: usize,
}

/// Senders configured by the user as domains or IPs
#[derive(Debug, Default)]
pub struct SenderList {
    ips: HashSet<IpAddr>,
    domains: Vec<String>,
}

impl SenderList {
    pub fn new(entries: &[String]) -> Self {
        let mut list = Self::default();
        for entry in entries {
            if let Ok(ip) = entry.trim().parse() {
                list.ips.insert(ip);
            } else if let Some(domain) = normalize(entry) {
                list.domains.push(domain);
            }
        }
        list
    }

    /// Returns true if the entry is an IP or a domain
    pub fn is_valid_entry(entry: &str) -> bool {
        entry.trim().parse::<IpAddr>().is_ok() || normalize(entry).is_some()
    }

    fn contains(&self, ip: &IpAddr, verified_domains: &[String]) -> bool {
        self.ips.contains(ip)
            || verified_domains
                .iter()
                .any(|v| self.domains.iter().any(|d| is_same_or_subdomain(v, d)))
    }
}

/// Optional limits for the reports that should be included in the result
#[derive(Debug, Default)]
pub struct Filter {
    /// Unix timestamp in seconds, reports ending before this are excluded
    pub after: Option<i64>,
    /// Unix timestamp in seconds, reports beginning after this are excluded
    pub before: Option<i64>,
    /// Lower case domain, reports for other domains are excluded
    pub domain: Option<String>,
}

impl Filter {
    fn matches(&self, report: &Report) -> bool {
        let range = &report.report_metadata.date_range;
        self.after
            .is_none_or(|after| i128::from(range.end) >= i128::from(after))
            && self
                .before
                .is_none_or(|before| i128::from(range.begin) <= i128::from(before))
            && self
                .domain
                .as_ref()
                .is_none_or(|domain| report.policy_published.domain.to_lowercase() == *domain)
    }
}

fn normalize(domain: &str) -> Option<String> {
    let domain = domain.trim().trim_matches('.').to_lowercase();
    if domain.contains('.') && !domain.contains('@') && domain.parse::<IpAddr>().is_err() {
        Some(domain)
    } else {
        None
    }
}

fn is_same_or_subdomain(domain: &str, parent: &str) -> bool {
    domain
        .strip_suffix(parent)
        .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
}

/// Get the registered domain, for example `example.co.uk` for `mail.example.co.uk`
fn registered_domain(domain: &str) -> &str {
    psl::domain_str(domain).unwrap_or(domain)
}

/// Get the name that identifies the organization or service behind a domain
fn service_name(domain: &str) -> String {
    let registered = registered_domain(domain);
    if SHARED_DOMAINS.contains(&registered) {
        String::from(domain)
    } else {
        String::from(registered)
    }
}

/// Prepared facts about a single record
struct Facts<'a> {
    record: &'a RecordType,
    /// All domains that passed SPF or DKIM
    verified_domains: Vec<String>,
    /// Service names of all foreign domains that passed DKIM or SPF
    services: Vec<String>,
    /// SPF or DKIM passed for the own domain
    own_domain_passed: bool,
    /// SPF was checked for the own domain and failed
    own_spf_failed: bool,
    /// Own domain could not be checked because of a temporary error
    own_temporary_error: bool,
    /// Domain and selector of own signatures together with the flag if it is valid
    own_signatures: Vec<(String, bool)>,
}

impl<'a> Facts<'a> {
    fn new(own_domain: &str, record: &'a RecordType) -> Self {
        let own_registered = registered_domain(own_domain);
        let mut facts = Self {
            record,
            verified_domains: Vec::new(),
            services: Vec::new(),
            own_domain_passed: false,
            own_spf_failed: false,
            own_temporary_error: false,
            own_signatures: Vec::new(),
        };

        // DKIM is first, since signatures are the better way to name a service
        for dkim in record.auth_results.dkim.iter().flatten() {
            let Some(domain) = normalize(&dkim.domain) else {
                continue;
            };
            let passed = dkim.result == DkimResultType::Pass;
            if registered_domain(&domain) == own_registered {
                facts.own_domain_passed |= passed;
                facts.own_temporary_error |= dkim.result == DkimResultType::TemporaryError;
                if let Some(selector) = &dkim.selector
                    && !selector.is_empty()
                {
                    let key = format!("{}._domainkey.{domain}", selector.to_lowercase());
                    facts.own_signatures.push((key, passed));
                }
            } else if passed {
                facts.add_service(domain);
            }
        }
        for spf in &record.auth_results.spf {
            let Some(domain) = normalize(&spf.domain) else {
                continue;
            };
            let passed = spf.result == SpfResultType::Pass;
            if registered_domain(&domain) == own_registered {
                facts.own_domain_passed |= passed;
                facts.own_temporary_error |= spf.result == SpfResultType::TemporaryError;
                facts.own_spf_failed |=
                    matches!(spf.result, SpfResultType::Fail | SpfResultType::SoftFail);
            } else if passed {
                facts.add_service(domain);
            }
        }
        facts
    }

    fn add_service(&mut self, domain: String) {
        let service = service_name(&domain);
        if !self.services.contains(&service) {
            self.services.push(service);
        }
        self.verified_domains.push(domain);
    }

    fn passed_spf(&self) -> bool {
        self.record.row.policy_evaluated.spf == Some(DmarcResultType::Pass)
    }

    /// Returns true if the receiver recognized the mail as forwarded
    fn reported_as_forwarded(&self) -> bool {
        let reasons = self.record.row.policy_evaluated.reason.iter().flatten();
        reasons.into_iter().any(|reason| match reason.kind {
            PolicyOverrideType::Forwarded
            | PolicyOverrideType::TrustedForwarder
            | PolicyOverrideType::MailingList => true,
            // There is no official value for ARC, but it is commonly used in the comment
            PolicyOverrideType::LocalPolicy => reason
                .comment
                .as_ref()
                .is_some_and(|comment| comment.to_lowercase().contains("arc=pass")),
            _ => false,
        })
    }
}

/// Everything that can be learned about the own senders of a domain from mails that passed DMARC
#[derive(Default)]
struct Knowledge {
    /// Servers that passed SPF
    servers: HashSet<IpAddr>,
    /// Names of services that delivered mails
    services: HashSet<String>,
    /// Number of mails for each signature by delivering service.
    /// None is used for mails that cannot be linked to a service.
    signatures: HashMap<String, HashMap<Option<String>, usize>>,
}

impl Knowledge {
    fn learn(&mut self, facts: &Facts) {
        if facts.record.has_dmarc_issue() || facts.reported_as_forwarded() {
            return;
        }
        if facts.passed_spf() {
            self.servers.insert(facts.record.row.source_ip);
        }
        self.services.extend(facts.services.iter().cloned());
        for (signature, passed) in &facts.own_signatures {
            if *passed {
                let sources = self.signatures.entry(signature.clone()).or_default();
                let service = facts.services.first().cloned();
                let count = sources.entry(service).or_default();
                *count = count.saturating_add(facts.record.row.count);
            }
        }
    }

    /// Checks if the mail contains a broken signature that is usually valid.
    /// Changes by forwarders and mailing lists are a common reason for this.
    /// But if the mail is coming from the service that normally creates this
    /// signature, there is something wrong with the service or its DNS records!
    fn is_broken_by_forwarding(&self, facts: &Facts) -> bool {
        facts.own_signatures.iter().any(|(signature, passed)| {
            let Some(sources) = self.signatures.get(signature) else {
                return false;
            };
            let total = sources.values().fold(0usize, |a, b| a.saturating_add(*b));
            let is_usual_source = facts.services.iter().any(|service| {
                sources
                    .get(&Some(service.clone()))
                    .is_some_and(|count| *count >= total.div_ceil(2))
            });
            !passed && !is_usual_source
        })
    }
}

fn classify(
    facts: &Facts,
    knowledge: &Knowledge,
    known: &SenderList,
    ignored: &SenderList,
) -> Reason {
    let ip = &facts.record.row.source_ip;
    if !facts.record.has_dmarc_issue() {
        return if !facts.passed_spf() && facts.own_spf_failed {
            Reason::OnlySpfFailed
        } else {
            Reason::Passed
        };
    }
    if ignored.contains(ip, &facts.verified_domains) {
        Reason::MarkedAsIgnored
    } else if facts.reported_as_forwarded() {
        Reason::ReportedAsForwarded
    } else if facts.own_temporary_error {
        Reason::TemporaryError
    } else if known.contains(ip, &facts.verified_domains) {
        Reason::MarkedAsKnown
    } else if facts.own_domain_passed {
        Reason::OwnDomainNotAccepted
    } else if facts.services.is_empty() && knowledge.servers.contains(ip) {
        // Servers might be shared, so this only counts when there are no signs of someone else
        Reason::KnownServer
    } else if knowledge.is_broken_by_forwarding(facts) {
        Reason::BrokenSignature
    } else if facts
        .services
        .iter()
        .any(|s| knowledge.services.contains(s))
    {
        Reason::KnownService
    } else if !facts.services.is_empty() {
        Reason::OtherDomain
    } else {
        Reason::NotAuthenticated
    }
}

fn policy_name(policy: &DispositionType) -> &'static str {
    match policy {
        DispositionType::None => "none",
        DispositionType::Quarantine => "quarantine",
        DispositionType::Reject => "reject",
    }
}

/// Collects the numbers that are required to judge a domain
struct DomainStats<'a> {
    latest: &'a Report,
    begin: u64,
    end: u64,
    passed: usize,
    failed: BTreeMap<Category, usize>,
}

impl<'a> DomainStats<'a> {
    fn new(report: &'a Report) -> Self {
        let range = &report.report_metadata.date_range;
        Self {
            latest: report,
            begin: range.begin,
            end: range.end,
            passed: 0,
            failed: BTreeMap::new(),
        }
    }

    fn add_report(&mut self, report: &'a Report) {
        let range = &report.report_metadata.date_range;
        if range.end > self.latest.report_metadata.date_range.end {
            self.latest = report;
        }
        self.begin = self.begin.min(range.begin);
        self.end = self.end.max(range.end);
    }

    fn status(&self, domain: &str) -> DomainStatus {
        let failed = |category| self.failed.get(&category).copied().unwrap_or(0);
        let (fix, check) = (failed(Category::Fix), failed(Category::Check));
        let days = self.end.saturating_sub(self.begin).div_ceil(24 * 60 * 60);

        // A few failed mails are normal and should not block a stricter policy
        let is_relevant =
            |count: usize| count > 0 && count as f64 / (self.passed as f64 + count as f64) > 0.01;

        let published = &self.latest.policy_published;
        let percentage = published.pct.unwrap_or(100);
        let next_policy = match published.p {
            DispositionType::None => Some("quarantine"),
            DispositionType::Quarantine if percentage < 100 => Some("quarantine"),
            DispositionType::Quarantine => Some("reject"),
            DispositionType::Reject if percentage < 100 => Some("reject"),
            DispositionType::Reject => None,
        };
        let verdict = if is_relevant(fix) {
            Verdict::Fix
        } else if next_policy.is_none() {
            Verdict::Enforced
        } else if days < MIN_DAYS {
            Verdict::NotEnoughData
        } else if is_relevant(check) {
            Verdict::Check
        } else if self.passed == 0 {
            Verdict::Unused
        } else {
            Verdict::Ready
        };
        let subdomain_policy = published.sp.as_ref().filter(|sp| **sp != published.p);
        DomainStatus {
            domain: String::from(domain),
            verdict,
            policy: policy_name(&published.p),
            subdomain_policy: subdomain_policy.map(policy_name),
            percentage,
            next_policy,
            days,
            passed: self.passed,
            fix,
            check,
            fake: failed(Category::Fake),
            harmless: failed(Category::Harmless),
            ignored: failed(Category::Ignored),
        }
    }
}

/// Result of the analysis
pub struct Insights {
    pub domains: Vec<DomainStatus>,
    senders: BTreeMap<SenderKey, SenderStats>,
}

impl Insights {
    pub fn new<'a>(
        reports: impl Iterator<Item = &'a Report> + Clone,
        filter: &Filter,
        known: &SenderList,
        ignored: &SenderList,
    ) -> Self {
        // Always learn from all reports to get the best results
        let mut knowledge: HashMap<String, Knowledge> = HashMap::new();
        for report in reports.clone() {
            let domain = report.policy_published.domain.to_lowercase();
            for record in &report.record {
                let facts = Facts::new(&domain, record);
                if let Some(knowledge) = knowledge.get_mut(&domain) {
                    knowledge.learn(&facts);
                } else {
                    let mut new_knowledge = Knowledge::default();
                    new_knowledge.learn(&facts);
                    knowledge.insert(domain.clone(), new_knowledge);
                }
            }
        }

        let no_knowledge = Knowledge::default();
        let mut domains: BTreeMap<String, DomainStats> = BTreeMap::new();
        let mut senders: BTreeMap<SenderKey, SenderStats> = BTreeMap::new();
        for report in reports.filter(|report| filter.matches(report)) {
            let range = &report.report_metadata.date_range;
            let domain = report.policy_published.domain.to_lowercase();
            let knowledge = knowledge.get(&domain).unwrap_or(&no_knowledge);
            let domain_stats = domains
                .entry(domain.clone())
                .or_insert_with(|| DomainStats::new(report));
            domain_stats.add_report(report);
            for record in &report.record {
                let facts = Facts::new(&domain, record);
                let reason = classify(&facts, knowledge, known, ignored);

                // Add to domain
                let count = record.row.count;
                let total = if record.has_dmarc_issue() {
                    domain_stats.failed.entry(reason.category()).or_default()
                } else {
                    &mut domain_stats.passed
                };
                *total = total.saturating_add(count);

                // Add to sender, prefer the already known service as name
                let name = facts
                    .services
                    .iter()
                    .find(|service| knowledge.services.contains(*service))
                    .or(facts.services.first());
                let ip = record.row.source_ip;
                let key = SenderKey {
                    domain: domain.clone(),
                    reason,
                    id: match name {
                        Some(name) => SenderId::Name(name.clone(), NameSource::Verified),
                        None => SenderId::Ip(ip),
                    },
                };
                let mut stats = SenderStats {
                    first_seen: range.begin,
                    last_seen: range.end,
                    ips: HashMap::from([(ip, count)]),
                    ..Default::default()
                };
                match record.row.policy_evaluated.disposition {
                    DispositionType::None => stats.delivered = count,
                    DispositionType::Quarantine => stats.quarantined = count,
                    DispositionType::Reject => stats.rejected = count,
                }
                senders.entry(key).or_default().merge(stats);
            }
        }

        let domains = domains
            .iter()
            .map(|(domain, stats)| stats.status(domain))
            .collect();
        Self { domains, senders }
    }

    /// Returns the IPs of all senders without a name, IPs with the most mails are first
    pub fn unnamed_ips(&self) -> Vec<IpAddr> {
        let mut ips: HashMap<IpAddr, usize> = HashMap::new();
        for (key, stats) in &self.senders {
            if let SenderId::Ip(ip) = key.id {
                let count = ips.entry(ip).or_default();
                *count = count.saturating_add(stats.count());
            }
        }
        let mut ips: Vec<(IpAddr, usize)> = ips.into_iter().collect();
        ips.sort_by_key(|(ip, count)| (Reverse(*count), *ip));
        ips.into_iter().map(|(ip, _)| ip).collect()
    }

    /// Returns all senders, the ones with the most mails are first.
    /// The supplied host names are used to name and group senders that are otherwise unknown.
    pub fn into_senders(self, host_names: &HashMap<IpAddr, String>) -> Vec<Sender> {
        let mut senders: BTreeMap<SenderKey, SenderStats> = BTreeMap::new();
        for (mut key, stats) in self.senders {
            if let SenderId::Ip(ip) = &key.id
                && let Some(host) = host_names.get(ip).and_then(|name| normalize(name))
            {
                key.id = SenderId::Name(service_name(&host), NameSource::Dns);
            }
            senders.entry(key).or_default().merge(stats);
        }
        let mut senders: Vec<Sender> = senders
            .into_iter()
            .map(|(key, stats)| {
                let count = stats.count();
                let ip_count = stats.ips.len();
                let mut ips: Vec<(IpAddr, usize)> = stats.ips.into_iter().collect();
                ips.sort_by_key(|(ip, count)| (Reverse(*count), *ip));
                let (name, name_source) = match key.id {
                    SenderId::Name(name, source) => (Some(name), Some(source)),
                    SenderId::Ip(_) => (None, None),
                };
                Sender {
                    domain: key.domain,
                    category: key.reason.category(),
                    reason: key.reason,
                    name,
                    name_source,
                    count,
                    delivered: stats.delivered,
                    quarantined: stats.quarantined,
                    rejected: stats.rejected,
                    first_seen: stats.first_seen,
                    last_seen: stats.last_seen,
                    ips: ips
                        .into_iter()
                        .take(MAX_LISTED_IPS)
                        .map(|(ip, _)| ip)
                        .collect(),
                    ip_count,
                }
            })
            .collect();
        senders.sort_by_key(|sender| Reverse(sender.count));
        senders
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: u64 = 24 * 60 * 60;

    /// Creates a record. DKIM values are `domain/selector/result`, SPF values are `domain/result`.
    fn record(ip: &str, count: usize, passed: (bool, bool), dkim: &[&str], spf: &str) -> String {
        let result = |passed| if passed { "pass" } else { "fail" };
        let dkim: String = dkim
            .iter()
            .map(|dkim| {
                let parts: Vec<&str> = dkim.split('/').collect();
                format!(
                    "<dkim><domain>{}</domain><selector>{}</selector><result>{}</result></dkim>",
                    parts[0], parts[1], parts[2]
                )
            })
            .collect();
        let (spf_domain, spf_result) = spf.split_once('/').unwrap();
        format!(
            "<record><row><source_ip>{ip}</source_ip><count>{count}</count><policy_evaluated>\
            <disposition>none</disposition><dkim>{}</dkim><spf>{}</spf></policy_evaluated></row>\
            <identifiers><header_from>example.com</header_from></identifiers><auth_results>{dkim}\
            <spf><domain>{spf_domain}</domain><result>{spf_result}</result></spf></auth_results></record>",
            result(passed.0),
            result(passed.1),
        )
    }

    fn report(policy: &str, begin: u64, end: u64, records: &[String]) -> Report {
        let xml = format!(
            "<feedback><report_metadata><org_name>org</org_name><email>a@example.org</email>\
            <report_id>id</report_id><date_range><begin>{begin}</begin><end>{end}</end></date_range>\
            </report_metadata><policy_published><domain>Example.com</domain>{policy}</policy_published>\
            {}</feedback>",
            records.join("")
        );
        Report::from_slice(xml.as_bytes()).unwrap()
    }

    fn insights(records: &[String]) -> Insights {
        let report = report("<p>none</p>", 0, 30 * DAY, records);
        let none = SenderList::default();
        Insights::new([&report].into_iter(), &Filter::default(), &none, &none)
    }

    /// Returns the reason for the record with the IP 192.0.2.99
    fn reason_with(records: &[String], known: &[&str], ignored: &[&str]) -> Reason {
        let list = |entries: &[&str]| {
            let entries: Vec<String> = entries.iter().map(|e| e.to_string()).collect();
            SenderList::new(&entries)
        };
        let report = report("<p>none</p>", 0, 30 * DAY, records);
        let insights = Insights::new(
            [&report].into_iter(),
            &Filter::default(),
            &list(known),
            &list(ignored),
        );
        let senders = insights.into_senders(&HashMap::new());
        let ip: IpAddr = "192.0.2.99".parse().unwrap();
        let mut matches = senders.iter().filter(|sender| sender.ips.contains(&ip));
        let reason = matches.next().unwrap().reason;
        assert!(matches.next().is_none());
        reason
    }

    fn reason(records: &[String]) -> Reason {
        reason_with(records, &[], &[])
    }

    const IP: &str = "192.0.2.99";
    const PASS: (bool, bool) = (true, true);
    const FAIL: (bool, bool) = (false, false);
    const ONLY_DKIM: (bool, bool) = (true, false);

    #[test]
    fn passed_mails() {
        let ok = record(IP, 1, PASS, &["example.com/s/pass"], "example.com/pass");
        assert_eq!(reason(&[ok]), Reason::Passed);

        // Forwarded without changes
        let forwarded = record(
            IP,
            1,
            ONLY_DKIM,
            &["example.com/s/pass"],
            "example.com/fail",
        );
        assert_eq!(reason(&[forwarded]), Reason::OnlySpfFailed);

        // Services with own bounce domain are fine
        let service = record(
            IP,
            1,
            ONLY_DKIM,
            &["example.com/s/pass"],
            "b.service.test/pass",
        );
        assert_eq!(reason(&[service]), Reason::Passed);
    }

    #[test]
    fn fake_and_unknown_mails() {
        let fake = record(IP, 1, FAIL, &[], "example.com/fail");
        assert_eq!(reason(&[fake]), Reason::NotAuthenticated);

        // An invented signature is not enough to look like a forwarded mail
        let fake = record(IP, 1, FAIL, &["example.com/fake/fail"], "example.com/fail");
        assert_eq!(reason(&[fake]), Reason::NotAuthenticated);

        let unknown = record(IP, 1, FAIL, &[], "mail.other.test/pass");
        assert_eq!(reason(std::slice::from_ref(&unknown)), Reason::OtherDomain);

        // Servers might be shared by different customers
        let ok = record(IP, 1, PASS, &[], "example.com/pass");
        let records = [ok, unknown];
        let senders = insights(&records).into_senders(&HashMap::new());
        assert!(senders.iter().any(|s| s.reason == Reason::OtherDomain));
        assert!(senders.iter().all(|s| s.category != Category::Fix));
    }

    #[test]
    fn known_server() {
        let ok = record(IP, 1, PASS, &[], "example.com/pass");
        let bad = record(IP, 1, FAIL, &[], "other.test/none");
        let senders = insights(&[ok, bad]).into_senders(&HashMap::new());
        assert!(senders.iter().any(|s| s.reason == Reason::KnownServer));

        // A forwarder that only passed DKIM is not an own server
        let ok = record(
            IP,
            1,
            ONLY_DKIM,
            &["example.com/s/pass"],
            "example.com/fail",
        );
        let bad = record(IP, 1, FAIL, &[], "example.com/fail");
        let senders = insights(&[ok, bad]).into_senders(&HashMap::new());
        assert!(senders.iter().any(|s| s.reason == Reason::NotAuthenticated));
    }

    #[test]
    fn known_service() {
        let ok = record(
            "192.0.2.1",
            10,
            ONLY_DKIM,
            &["example.com/s/pass", "service.test/x/pass"],
            "b1.service.test/pass",
        );
        let bad = record(
            IP,
            1,
            FAIL,
            &["service.test/x/pass"],
            "b2.service.test/pass",
        );
        assert_eq!(reason(&[ok, bad]), Reason::KnownService);
    }

    #[test]
    fn tenants_are_different_services() {
        let ok = record(
            "192.0.2.1",
            10,
            ONLY_DKIM,
            &["example.com/s/pass", "mine.onmicrosoft.com/x/pass"],
            "example.com/none",
        );
        let other = record(
            IP,
            1,
            FAIL,
            &["other.onmicrosoft.com/x/pass"],
            "example.com/fail",
        );
        assert_eq!(reason(&[ok, other]), Reason::OtherDomain);
    }

    #[test]
    fn broken_signatures() {
        let own = record(
            "192.0.2.1",
            100,
            PASS,
            &["example.com/own/pass"],
            "example.com/pass",
        );
        let service = record(
            "192.0.2.2",
            100,
            ONLY_DKIM,
            &["example.com/news/pass"],
            "service.test/pass",
        );
        let forwarded = record(
            "192.0.2.3",
            5,
            ONLY_DKIM,
            &["example.com/own/pass"],
            "list.test/pass",
        );
        let reason = |dkim: &str, spf: &str| {
            let broken = record(IP, 1, FAIL, &[dkim], spf);
            reason(&[own.clone(), service.clone(), forwarded.clone(), broken])
        };

        // Changed by a forwarder, even if it was already seen before
        let dkim = "example.com/own/fail";
        assert_eq!(reason(dkim, "new.test/pass"), Reason::BrokenSignature);
        assert_eq!(reason(dkim, "list.test/pass"), Reason::BrokenSignature);
        assert_eq!(reason(dkim, "example.com/fail"), Reason::BrokenSignature);

        // Broken at the service that is responsible for this signature
        let dkim = "example.com/news/fail";
        assert_eq!(reason(dkim, "service.test/pass"), Reason::KnownService);
        assert_eq!(reason(dkim, "list.test/pass"), Reason::BrokenSignature);
    }

    #[test]
    fn special_reasons() {
        // Strict alignment
        let strict = record(IP, 1, FAIL, &["sub.example.com/s/pass"], "other.test/none");
        assert_eq!(reason(&[strict]), Reason::OwnDomainNotAccepted);

        let error = record(IP, 1, FAIL, &["example.com/s/temperror"], "other.test/pass");
        assert_eq!(reason(&[error]), Reason::TemporaryError);

        let other = record(IP, 1, FAIL, &[], "other.test/pass");
        for (xml, expected) in [
            ("<type>forwarded</type>", Reason::ReportedAsForwarded),
            ("<type>mailing_list</type>", Reason::ReportedAsForwarded),
            (
                "<type>local_policy</type><comment>arc=pass</comment>",
                Reason::ReportedAsForwarded,
            ),
            ("<type>local_policy</type>", Reason::OtherDomain),
        ] {
            let xml = format!("<reason>{xml}</reason></policy_evaluated>");
            let record = other.replace("</policy_evaluated>", &xml);
            assert_eq!(reason(&[record]), expected);
        }
    }

    #[test]
    fn configured_senders() {
        let other = record(IP, 1, FAIL, &[], "mail.other.test/pass");
        let records = [other];
        let known = Reason::MarkedAsKnown;
        let ignored = Reason::MarkedAsIgnored;
        assert_eq!(reason_with(&records, &["Other.test"], &[]), known);
        assert_eq!(reason_with(&records, &[IP], &[]), known);
        assert_eq!(
            reason_with(&records, &["", "er.test"], &[]),
            Reason::OtherDomain
        );
        assert_eq!(reason_with(&records, &[IP], &["other.test"]), ignored);

        // Domains must be verified
        let fake = record(IP, 1, FAIL, &["other.test/s/fail"], "other.test/fail");
        assert_eq!(
            reason_with(&[fake], &[], &["other.test"]),
            Reason::NotAuthenticated
        );
    }

    #[test]
    fn host_names_only_change_the_name() {
        let ok = record(
            "192.0.2.1",
            10,
            ONLY_DKIM,
            &["example.com/s/pass"],
            "service.test/pass",
        );
        let records = [
            ok,
            record(IP, 1, FAIL, &[], "example.com/fail"),
            record("192.0.2.98", 2, FAIL, &[], "example.com/fail"),
        ];
        let insights = insights(&records);
        let ips: Vec<IpAddr> = ["192.0.2.98", IP].map(|ip| ip.parse().unwrap()).to_vec();
        assert_eq!(insights.unnamed_ips(), ips);

        // The host name of the known service does not help an attacker
        let names = ips.iter().map(|ip| (*ip, String::from("a.service.test.")));
        let senders = insights.into_senders(&names.collect());
        assert_eq!(senders.len(), 2);
        let fake = &senders[1];
        assert_eq!(fake.reason, Reason::NotAuthenticated);
        assert_eq!(fake.name.as_deref(), Some("service.test"));
        assert_eq!(fake.name_source, Some(NameSource::Dns));
        assert_eq!((fake.count, fake.delivered, fake.ip_count), (3, 3, 2));
        assert_eq!(fake.ips, ips);
    }

    #[test]
    fn verdicts() {
        let ok = record("192.0.2.1", 1000, PASS, &[], "example.com/pass");
        let bad = |count| record("192.0.2.1", count, FAIL, &[], "example.com/none");
        let unknown = record("192.0.2.2", 500, FAIL, &[], "other.test/pass");
        let fake = record("192.0.2.3", 5000, FAIL, &[], "example.com/fail");
        let status = |policy: &str, days: u64, records: &[&String]| {
            let records: Vec<String> = records.iter().map(|r| r.to_string()).collect();
            let report = report(policy, 0, days * DAY, &records);
            let none = SenderList::default();
            let insights = Insights::new([&report].into_iter(), &Filter::default(), &none, &none);
            let status = insights.domains.into_iter().next().unwrap();
            assert_eq!(status.domain, "example.com");
            (status.verdict, status.next_policy)
        };
        let none = "<p>none</p>";
        let quarantine = Some("quarantine");
        assert_eq!(
            status(none, 30, &[&ok, &fake]),
            (Verdict::Ready, quarantine)
        );
        assert_eq!(
            status(none, 30, &[&ok, &bad(5)]),
            (Verdict::Ready, quarantine)
        );
        assert_eq!(
            status(none, 30, &[&ok, &bad(50)]),
            (Verdict::Fix, quarantine)
        );
        assert_eq!(
            status(none, 30, &[&ok, &unknown]),
            (Verdict::Check, quarantine)
        );
        assert_eq!(status(none, 30, &[&fake]), (Verdict::Unused, quarantine));
        assert_eq!(
            status(none, 5, &[&ok]),
            (Verdict::NotEnoughData, quarantine)
        );

        let next = |policy: &str| status(policy, 30, &[&ok]);
        assert_eq!(next("<p>quarantine</p>"), (Verdict::Ready, Some("reject")));
        let partial = "<p>quarantine</p><pct>50</pct>";
        assert_eq!(next(partial), (Verdict::Ready, quarantine));
        let reject = "<p>reject</p>";
        assert_eq!(next(reject), (Verdict::Enforced, None));
        assert_eq!(status(reject, 30, &[&ok, &bad(50)]), (Verdict::Fix, None));
    }

    #[test]
    fn filters() {
        let ok = record("192.0.2.1", 1, PASS, &[], "example.com/pass");
        let bad = record(IP, 1, FAIL, &[], "example.com/none");
        let bad = bad.replace(IP, "192.0.2.1");
        let old = report("<p>none</p>", 0, DAY, &[ok]);
        let new = report("<p>reject</p><sp>none</sp>", 9 * DAY, 10 * DAY, &[bad]);
        let none = SenderList::default();
        let run = |filter| Insights::new([&old, &new].into_iter(), &filter, &none, &none);

        // Knowledge from excluded reports is still used
        let filter = Filter {
            after: Some(5 * DAY as i64),
            ..Default::default()
        };
        let result = run(filter);
        assert_eq!(result.domains[0].days, 1);
        let senders = result.into_senders(&HashMap::new());
        assert_eq!(senders.len(), 1);
        assert_eq!(senders[0].reason, Reason::KnownServer);

        // The latest policy wins
        let result = run(Filter::default());
        assert_eq!(result.domains.len(), 1);
        assert_eq!(result.domains[0].days, 10);
        assert_eq!(result.domains[0].policy, "reject");
        assert_eq!(result.domains[0].subdomain_policy, Some("none"));

        let filter = Filter {
            before: Some(-1),
            ..Default::default()
        };
        assert!(run(filter).domains.is_empty());
        let filter = Filter {
            domain: Some(String::from("example.org")),
            ..Default::default()
        };
        assert!(run(filter).domains.is_empty());
    }

    #[test]
    fn domain_names() {
        assert_eq!(normalize(" Example.COM. ").unwrap(), "example.com");
        for invalid in [
            "",
            ".",
            "localhost",
            "192.0.2.1",
            "2001:db8::1",
            "a@example.com",
        ] {
            assert!(normalize(invalid).is_none(), "{invalid}");
        }
        assert_eq!(service_name("a.b.example.co.uk"), "example.co.uk");
        assert_eq!(service_name("a.onmicrosoft.com"), "a.onmicrosoft.com");
        assert!(is_same_or_subdomain("a.example.com", "example.com"));
        assert!(!is_same_or_subdomain("notexample.com", "example.com"));
    }
}
