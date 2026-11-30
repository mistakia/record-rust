//! The `_record-api._tcp.local` advertisement browsed back on loopback: a
//! browser on the same mDNS port resolves the instance under the host name
//! with `node_url` and `peer_id` in its TXT record, and sees it removed by
//! the goodbye after stop. Both sides use a free port rather than 5353, so a
//! host's own mDNS responder never interferes.

use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::time::{Duration, Instant};

use mdns_sd::{IfKind, ServiceDaemon, ServiceEvent};
use record_node::local_network_advertisement::{LocalNetworkAdvertisement, SERVICE_TYPE};

const PEER_ID: &str = "12D3KooWQLvRR8WUAsgQWaduVRtSwKTheBtGCnNtm9QF1ZNvFvy5";

fn free_udp_port() -> u16 {
    UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn next_event(events: &mdns_sd::Receiver<ServiceEvent>, deadline: Instant, what: &str) -> ServiceEvent {
    let left = deadline.saturating_duration_since(Instant::now());
    events
        .recv_timeout(left)
        .unwrap_or_else(|_| panic!("timed out waiting for {what}"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_advertisement_is_browsed_back_and_withdrawn_by_its_goodbye() {
    let mdns_port = free_udp_port();
    let advertisement =
        LocalNetworkAdvertisement::start_on("http://127.0.0.1:8325/api", PEER_ID, "lan-test", mdns_port).unwrap();

    let browser = ServiceDaemon::new_with_port(mdns_port).unwrap();
    browser.disable_interface(IfKind::All).unwrap();
    browser
        .enable_interface(IfKind::Addr(IpAddr::V4(Ipv4Addr::LOCALHOST)))
        .unwrap();
    let events = browser.browse(SERVICE_TYPE).unwrap();
    let deadline = Instant::now() + Duration::from_secs(15);
    let resolved = loop {
        if let ServiceEvent::ServiceResolved(service) = next_event(&events, deadline, "the service resolved") {
            break service;
        }
    };
    assert_eq!(resolved.get_fullname(), format!("lan-test.{SERVICE_TYPE}"));
    assert_eq!(resolved.get_property_val_str("node_url"), Some("http://127.0.0.1:8325"));
    assert_eq!(resolved.get_property_val_str("peer_id"), Some(PEER_ID));
    assert_eq!(resolved.get_port(), 8325);
    assert!(resolved.get_addresses_v4().contains(&Ipv4Addr::LOCALHOST));

    advertisement.stop().await;
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let ServiceEvent::ServiceRemoved(_, fullname) = next_event(&events, deadline, "the goodbye") {
            assert_eq!(fullname, format!("lan-test.{SERVICE_TYPE}"));
            break;
        }
    }
    let _ = browser.shutdown();
}

#[test]
fn an_address_the_host_does_not_hold_is_refused() {
    let error = LocalNetworkAdvertisement::start_on("http://192.0.2.77:8325", PEER_ID, "lan-test", free_udp_port())
        .err()
        .expect("an address this host does not hold");
    assert!(error.to_string().contains("192.0.2.77"), "{error}");
}
