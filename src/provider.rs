//! Recipient provider detection for address-specific SMTP groups.
//!
//! Well-known consumer domains are hard-coded. Custom domains (Google
//! Workspace, Office 365, Yahoo Business) are learned from the MX hosts that
//! the address validation probe reports, and remembered per domain.

use serde_json::Value;

pub const GMAIL: &str = "gmail";
pub const YAHOO: &str = "yahoo";
pub const OUTLOOK: &str = "outlook";

pub const PROVIDERS: [&str; 3] = [GMAIL, YAHOO, OUTLOOK];

const GMAIL_DOMAINS: &[&str] = &["gmail.com", "googlemail.com"];

const YAHOO_DOMAINS: &[&str] = &[
    "yahoo.com",
    "yahoo.co.uk",
    "yahoo.co.in",
    "yahoo.co.jp",
    "yahoo.com.au",
    "yahoo.com.br",
    "yahoo.com.mx",
    "yahoo.com.ar",
    "yahoo.com.sg",
    "yahoo.ca",
    "yahoo.de",
    "yahoo.fr",
    "yahoo.es",
    "yahoo.it",
    "yahoo.in",
    "yahoo.com.tw",
    "ymail.com",
    "rocketmail.com",
    "myyahoo.com",
    "aol.com",
    "aol.co.uk",
    "aol.de",
    "aol.fr",
    "aol.in",
    "aim.com",
    "wow.com",
    "netscape.net",
    "love.com",
    "games.com",
];

const OUTLOOK_DOMAINS: &[&str] = &[
    "outlook.com",
    "outlook.co.uk",
    "outlook.de",
    "outlook.fr",
    "hotmail.com",
    "hotmail.co.uk",
    "hotmail.fr",
    "hotmail.de",
    "hotmail.es",
    "hotmail.it",
    "live.com",
    "live.co.uk",
    "msn.com",
    "office365.com",
    "office.com",
];

fn normalize_domain(domain: &str) -> String {
    domain.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn domain_matches(domain: &str, known: &str) -> bool {
    domain == known || domain.ends_with(&format!(".{known}"))
}

fn matches_any(domain: &str, known: &[&str]) -> bool {
    known.iter().any(|entry| domain_matches(domain, entry))
}

/// Detects the provider for a well-known recipient domain.
pub fn provider_from_domain(domain: &str) -> Option<&'static str> {
    let domain = normalize_domain(domain);
    let domain = domain.rsplit_once('@').map(|(_, d)| d).unwrap_or(&domain);
    let domain = normalize_domain(domain);
    if domain.is_empty() {
        return None;
    }
    if matches_any(&domain, GMAIL_DOMAINS) {
        Some(GMAIL)
    } else if matches_any(&domain, YAHOO_DOMAINS) {
        Some(YAHOO)
    } else if matches_any(&domain, OUTLOOK_DOMAINS) {
        Some(OUTLOOK)
    } else {
        None
    }
}

/// Detects the provider from one MX hostname (or a stage text containing it).
pub fn provider_from_mx_host(mx: &str) -> Option<&'static str> {
    let mx = normalize_domain(mx);
    if mx.is_empty() {
        return None;
    }

    if mx.contains("google.com")
        || mx.contains("googlemail.com")
        || mx.contains("gmail-smtp")
        || mx.contains("smtp.google")
    {
        return Some(GMAIL);
    }

    if mx.contains("mail.protection.outlook.com")
        || mx.contains("protection.outlook.com")
        || mx.contains("outlook.com")
        || mx.contains("hotmail.com")
        || mx.contains("office365.com")
        || mx.contains("live.com")
        || mx.contains("msn.com")
        || mx.contains("microsoft.com")
    {
        return Some(OUTLOOK);
    }

    if mx.contains("yahoodns")
        || mx.contains("yahoo.com")
        || mx.contains("yahoo.co")
        || mx.contains("ymail.com")
        || mx.contains("aol.com")
        || mx.contains("rocketmail.com")
        || mx.contains("myyahoo.com")
        || mx.contains("yahoo-inc.com")
    {
        return Some(YAHOO);
    }

    None
}

/// Walks a validation stage payload and looks for any known MX hostname.
pub fn provider_from_stage(stage: &Value) -> Option<&'static str> {
    match stage {
        Value::String(text) => provider_from_mx_host(text),
        Value::Array(items) => items.iter().find_map(provider_from_stage),
        Value::Object(map) => map.values().find_map(provider_from_stage),
        _ => None,
    }
}

/// Normalises a provider key from configuration / API input.
pub fn normalize_provider_key(value: &str) -> Option<&'static str> {
    match value.trim().to_ascii_lowercase().as_str() {
        "gmail" | "google" | "google_workspace" | "google-workspace" | "workspace" => Some(GMAIL),
        "yahoo" | "aol" | "ymail" => Some(YAHOO),
        "outlook" | "hotmail" | "office365" | "office_365" | "o365" | "microsoft" => Some(OUTLOOK),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hardcoded_domains_are_detected() {
        assert_eq!(provider_from_domain("Lead@Gmail.com"), Some(GMAIL));
        assert_eq!(provider_from_domain("x@yahoo.co.uk"), Some(YAHOO));
        assert_eq!(provider_from_domain("x@hotmail.com"), Some(OUTLOOK));
        assert_eq!(provider_from_domain("x@outlook.com"), Some(OUTLOOK));
        assert_eq!(provider_from_domain("x@custom-domain.test"), None);
    }

    #[test]
    fn mx_hosts_identify_workspace_office365_and_yahoo_business() {
        assert_eq!(
            provider_from_mx_host("aspmx.l.google.com"),
            Some(GMAIL)
        );
        assert_eq!(
            provider_from_mx_host("contoso-com.mail.protection.outlook.com"),
            Some(OUTLOOK)
        );
        assert_eq!(
            provider_from_mx_host("mta5.am0.yahoodns.net"),
            Some(YAHOO)
        );
    }

    #[test]
    fn stage_payload_is_searched_recursively() {
        let stage = serde_json::json!({
            "type": "mxLookup",
            "records": ["10 alt1.aspmx.l.google.com."]
        });
        assert_eq!(provider_from_stage(&stage), Some(GMAIL));
    }
}
