//! Advertises the node's client API on the local network as
//! `_record-api._tcp` (chapter 8, DNS-SD over multicast DNS), as record-node
//! 908a4fb's `network/local-network-advertisement.ts` does, so a client on
//! the same LAN lists it without typing an address. The TXT record carries
//! `node_url` (the URL to call, which may be a reverse proxy's address its
//! certificate names) and `peer_id` (which the client matches against
//! `GET /settings`). The responder answers only on the interface holding
//! the node URL's IPv4 host, announces twice a second apart (RFC 6762 §8.3),
//! and sends a TTL-zero goodbye when stopped. The instance name is the host
//! name, so it needs no conflict probing. Discovery is unauthenticated: a
//! client never sends a token to a discovered URL.

use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::time::Duration;

use anyhow::{anyhow, Result};
use mdns_sd::{IfKind, ServiceDaemon, ServiceInfo};

pub const SERVICE_TYPE: &str = "_record-api._tcp.local.";

/// The standard multicast DNS port.
pub const MDNS_PORT: u16 = 5353;

/// How long a stop waits for the goodbye to go out.
const GOODBYE_WAIT: Duration = Duration::from_secs(1);

/// The host's short name: its first label, or `record-node`.
pub fn short_host_name() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .or_else(|| std::env::var("HOSTNAME").ok())
        .and_then(|name| name.trim().split('.').next().map(str::to_owned))
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "record-node".to_owned())
}

/// A running advertisement; [`LocalNetworkAdvertisement::stop`] withdraws it.
pub struct LocalNetworkAdvertisement {
    daemon: ServiceDaemon,
    fullname: String,
}

impl LocalNetworkAdvertisement {
    /// Advertise `node_url` and `peer_id` under this host's name on the
    /// standard port.
    pub fn start(node_url: &str, peer_id: &str) -> Result<Self> {
        Self::start_on(node_url, peer_id, &short_host_name(), MDNS_PORT)
    }

    /// Advertise on `mdns_port`, 5353 except under test.
    pub fn start_on(node_url: &str, peer_id: &str, host_name: &str, mdns_port: u16) -> Result<Self> {
        let url = url::Url::parse(node_url).map_err(|error| anyhow!("node_url {node_url}: {error}"))?;
        let address: Ipv4Addr = url
            .host_str()
            .and_then(|host| host.parse().ok())
            .ok_or_else(|| anyhow!("node_url {node_url} names no IPv4 address"))?;
        // Binding proves the host holds the address; an advertisement on an
        // address it does not hold would go nowhere without a word.
        UdpSocket::bind((address, 0)).map_err(|_| anyhow!("no interface on this host has the address {address}"))?;
        let port = url
            .port_or_known_default()
            .ok_or_else(|| anyhow!("node_url {node_url} names no port"))?;
        let daemon = ServiceDaemon::new_with_port(mdns_port).map_err(|error| anyhow!("mdns: {error}"))?;
        daemon
            .disable_interface(IfKind::All)
            .and_then(|()| daemon.enable_interface(IfKind::Addr(IpAddr::V4(address))))
            .map_err(|error| anyhow!("mdns interface {address}: {error}"))?;
        let origin = url.origin().ascii_serialization();
        let mut service = ServiceInfo::new(
            SERVICE_TYPE,
            host_name,
            &format!("record-node-{host_name}.local."),
            IpAddr::V4(address),
            port,
            [("node_url", origin.as_str()), ("peer_id", peer_id)].as_slice(),
        )
        .map_err(|error| anyhow!("mdns service: {error}"))?;
        service.set_requires_probe(false);
        let fullname = service.get_fullname().to_owned();
        daemon
            .register(service)
            .map_err(|error| anyhow!("mdns register: {error}"))?;
        Ok(Self { daemon, fullname })
    }

    /// Send the goodbye and stop answering.
    pub async fn stop(self) {
        let Self { daemon, fullname } = self;
        let _ = tokio::task::spawn_blocking(move || {
            if let Ok(status) = daemon.unregister(&fullname) {
                let _ = status.recv_timeout(GOODBYE_WAIT);
            }
            if let Ok(status) = daemon.shutdown() {
                let _ = status.recv_timeout(GOODBYE_WAIT);
            }
        })
        .await;
    }
}
