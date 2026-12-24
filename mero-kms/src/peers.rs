//! Where a replica finds the others.
//!
//! A cluster replaces replicas while it runs, so a peer named by a DNS name
//! stands for every address behind it, looked up again on each use.

use std::collections::HashSet;
use std::net::IpAddr;
#[cfg(test)]
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tracing::warn;

use crate::counters::MAX_REPLICAS;

/// Most addresses asked at once: a full cluster, each with a successor.
const MAX_ADDRESSES: usize = 2 * MAX_REPLICAS;
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);

/// The configured peers (`MERO_KMS_PEERS`), as base URLs.
#[derive(Clone, Debug, Default)]
pub(crate) struct Peers {
    urls: Vec<String>,
    /// Stands in for DNS: the addresses as they are now.
    #[cfg(test)]
    live: Option<Arc<Mutex<Vec<String>>>>,
}

impl Peers {
    pub(crate) fn new(urls: Vec<String>) -> Self {
        Self {
            urls,
            #[cfg(test)]
            live: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn live(addresses: Arc<Mutex<Vec<String>>>) -> Self {
        Self {
            urls: Vec::new(),
            live: Some(addresses),
        }
    }

    /// One base URL per address behind the peers now. A name that does not
    /// resolve is returned as it is, so the request to it reports the failure.
    pub(crate) async fn addresses(&self) -> Vec<String> {
        #[cfg(test)]
        if let Some(live) = &self.live {
            return live.lock().unwrap().clone();
        }
        let mut out = Vec::new();
        for url in &self.urls {
            let found = lookup(url).await;
            if found.is_empty() {
                out.push(url.clone());
            }
            out.extend(found.into_iter().filter_map(|ip| at_address(url, ip)));
        }
        distinct(out)
    }
}

fn distinct(addresses: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out: Vec<String> = addresses
        .into_iter()
        .filter(|address| seen.insert(address.clone()))
        .collect();
    if out.len() > MAX_ADDRESSES {
        warn!("{} peers named, asking only {MAX_ADDRESSES}", out.len());
        out.truncate(MAX_ADDRESSES);
    }
    out
}

/// The addresses of an `http` peer's name. An `https` peer keeps its name,
/// which its certificate is checked against.
async fn lookup(url: &str) -> Vec<IpAddr> {
    let Ok(url) = reqwest::Url::parse(url) else {
        return Vec::new();
    };
    let (Some(name), Some(port), "http") =
        (url.domain(), url.port_or_known_default(), url.scheme())
    else {
        return Vec::new();
    };
    let found = tokio::time::timeout(LOOKUP_TIMEOUT, tokio::net::lookup_host((name, port))).await;
    let Ok(Ok(found)) = found else {
        return Vec::new();
    };
    found.map(|address| address.ip()).collect()
}

fn at_address(url: &str, ip: IpAddr) -> Option<String> {
    let mut url = reqwest::Url::parse(url).ok()?;
    url.set_ip_host(ip).ok()?;
    Some(url.as_str().trim_end_matches('/').to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn addresses(url: &str) -> Vec<String> {
        Peers::new(vec![url.to_owned()]).addresses().await
    }

    #[tokio::test]
    async fn an_http_name_becomes_its_addresses() {
        let found = addresses("http://localhost:8080").await;
        assert!(
            found.contains(&"http://127.0.0.1:8080".to_owned()),
            "{found:?}"
        );
        assert!(!found.contains(&"http://localhost:8080".to_owned()));
    }

    #[tokio::test]
    async fn an_address_an_https_name_and_an_unknown_name_are_kept() {
        for url in [
            "http://10.0.0.5:8080",
            "https://localhost:8443",
            "http://nobody.invalid:8080",
        ] {
            assert_eq!(addresses(url).await, [url]);
        }
    }

    #[tokio::test]
    async fn an_address_named_twice_is_asked_once() {
        let peers = Peers::new(vec!["http://10.0.0.5:8080".to_owned(); 3]);
        assert_eq!(peers.addresses().await, ["http://10.0.0.5:8080"]);
    }

    #[tokio::test]
    async fn no_more_than_two_full_clusters_are_asked() {
        let urls = (0..40).map(|i| format!("http://10.0.0.{i}:8080")).collect();
        assert_eq!(Peers::new(urls).addresses().await.len(), 30);
    }

    #[test]
    fn an_ipv6_address_is_bracketed() {
        assert_eq!(
            at_address("http://kms.internal:8080", "::1".parse().unwrap()).unwrap(),
            "http://[::1]:8080"
        );
    }
}
