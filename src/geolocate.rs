use crate::http_client::http_request;
use anyhow::{Context, Result, ensure};
use hyper::{Method, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::net::IpAddr;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Location {
    #[serde(rename = "as")]
    pub autonomous_system: Option<String>,
    pub country: Option<String>,
    pub city: Option<String>,
    pub country_code: Option<String>,
    pub hosting: Option<bool>,
    pub isp: Option<String>,
    pub lat: Option<f64>,
    pub lon: Option<f64>,
    pub org: Option<String>,
    pub proxy: Option<bool>,
    pub region_name: Option<String>,
    pub timezone: Option<String>,
}

impl Location {
    /// Current backend allows 45 requests per minute
    /// Returns None if there is no location, for example for private IPs
    pub async fn from_ip(ip: &IpAddr) -> Result<Option<Self>> {
        // Create URL
        let url = format!(
            "http://ip-api.com/json/{ip}?fields=status,country,countryCode,regionName,city,lat,lon,timezone,isp,org,as,proxy,hosting,query"
        );

        // Send HTTP request
        let (status, _, body) = http_request(Method::GET, &url, &HashMap::new(), Vec::new())
            .await
            .context("Failed to send HTTP request")?;
        ensure!(status == StatusCode::OK);

        Self::from_json(&body)
    }

    fn from_json(json: &[u8]) -> Result<Option<Self>> {
        let value: Value =
            serde_json::from_slice(json).context("Failed to parse HTTP response as JSON")?;
        if value["status"] == "fail" {
            return Ok(None);
        }
        let location =
            serde_json::from_value(value).context("Failed to parse location from JSON")?;
        Ok(Some(location))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_response() {
        let json = br#"{"status":"success","country":"C","countryCode":"CC","regionName":"R",
            "city":"X","lat":1.5,"lon":2.5,"timezone":"T","isp":"I","org":"O","as":"AS1",
            "proxy":false,"hosting":true,"query":"1.1.1.1"}"#;
        let location = Location::from_json(json).unwrap().unwrap();
        assert_eq!(location.city.as_deref(), Some("X"));
        assert_eq!(location.autonomous_system.as_deref(), Some("AS1"));

        let json = br#"{"status":"fail","query":"192.168.0.1"}"#;
        assert!(Location::from_json(json).unwrap().is_none());

        assert!(Location::from_json(b"").is_err());
    }
}
