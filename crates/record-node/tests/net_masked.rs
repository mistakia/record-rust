//! A masked node dials only through its Tor SOCKS5 proxy (§5.6.2): a local
//! SOCKS5 stub stands in for Tor and sees the per-destination credentials
//! (user `host:port`, password `record`) and the hostname unresolved, then
//! carries the connection to a second node; a private address is refused
//! before the stub is ever reached.

mod common;

use std::sync::{Arc, Mutex};

use common::network::{dial_address, eventually, loopback_config, start_node};
use libp2p::multiaddr::Protocol;
use libp2p::Multiaddr;
use record_node::config::{NetworkConfig, NetworkMode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// What the stub saw on one SOCKS5 connection.
#[derive(Clone, Debug, Default, PartialEq)]
struct Seen {
    user: String,
    password: String,
    host: String,
    port: u16,
}

struct SocksStub {
    address: String,
    seen: Arc<Mutex<Vec<Seen>>>,
}

/// A SOCKS5 proxy that requires username and password authentication,
/// takes only CONNECT to a domain name, and connects every destination to
/// 127.0.0.1 on the requested port.
async fn socks_stub() -> SocksStub {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let record = Arc::clone(&seen);
    tokio::spawn(async move {
        loop {
            let (socket, _) = listener.accept().await.unwrap();
            let record = Arc::clone(&record);
            tokio::spawn(async move {
                if let Ok((client, seen)) = negotiate(socket).await {
                    record.lock().unwrap().push(seen.clone());
                    let mut client = client;
                    let mut target = TcpStream::connect(("127.0.0.1", seen.port)).await.unwrap();
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut target).await;
                }
            });
        }
    });
    SocksStub { address, seen }
}

async fn read_string(socket: &mut TcpStream) -> std::io::Result<String> {
    let length = socket.read_u8().await? as usize;
    let mut bytes = vec![0; length];
    socket.read_exact(&mut bytes).await?;
    Ok(String::from_utf8(bytes).expect("utf-8"))
}

async fn negotiate(mut socket: TcpStream) -> std::io::Result<(TcpStream, Seen)> {
    assert_eq!(socket.read_u8().await?, 5, "SOCKS version");
    let methods = socket.read_u8().await? as usize;
    let mut offered = vec![0; methods];
    socket.read_exact(&mut offered).await?;
    assert!(offered.contains(&2), "username and password authentication offered");
    socket.write_all(&[5, 2]).await?;
    assert_eq!(socket.read_u8().await?, 1, "auth subnegotiation version");
    let user = read_string(&mut socket).await?;
    let password = read_string(&mut socket).await?;
    socket.write_all(&[1, 0]).await?;
    let mut request = [0; 4];
    socket.read_exact(&mut request).await?;
    assert_eq!(&request[..3], &[5, 1, 0], "CONNECT");
    assert_eq!(request[3], 3, "the destination is a domain name, unresolved");
    let host = read_string(&mut socket).await?;
    let port = socket.read_u16().await?;
    socket.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).await?;
    Ok((
        socket,
        Seen {
            user,
            password,
            host,
            port,
        },
    ))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_masked_node_dials_through_socks_and_refuses_private_addresses() {
    let target = start_node(&loopback_config());
    let target_address = dial_address(&target).await;
    let port = target_address
        .iter()
        .find_map(|part| match part {
            Protocol::Tcp(port) => Some(port),
            _ => None,
        })
        .unwrap();
    let target_id = target.network.peer_id();

    let stub = socks_stub().await;
    let masked = start_node(&NetworkConfig {
        mode: NetworkMode::Masked,
        listen: Vec::new(),
        tor_socks_address: Some(stub.address.clone()),
        ..loopback_config()
    });
    assert!(
        masked.network.addresses().is_empty(),
        "a masked node advertises nothing"
    );

    // The loopback address the target listens on is private: refused by the
    // gate, so the stub never sees a connection.
    let refused = masked.network.dial(target_address.clone()).await;
    assert!(refused.is_err(), "a private address was dialed: {refused:?}");
    assert!(
        stub.seen.lock().unwrap().is_empty(),
        "the private dial reached the proxy"
    );

    let hostname: Multiaddr = format!("/dns4/target.record.example/tcp/{port}/p2p/{target_id}")
        .parse()
        .unwrap();
    assert_eq!(masked.network.dial(hostname).await, Ok(target_id));
    let seen = stub.seen.lock().unwrap().clone();
    assert_eq!(
        seen,
        vec![Seen {
            user: format!("target.record.example:{port}"),
            password: "record".to_owned(),
            host: "target.record.example".to_owned(),
            port,
        }]
    );
    eventually("the masked node in the target's peers", || {
        target
            .network
            .peers()
            .into_iter()
            .find(|peer| peer.peer_id == masked.network.peer_id())
    })
    .await;

    masked.network.shutdown().await;
    target.network.shutdown().await;
}
