//! The node's lifecycle (§8.4): open the peer, which locks the data
//! directory first, start the libp2p swarm with the stored peer key and the
//! replication engine above it when a network is configured, start the
//! census when configured, serve the API on the loopback listener and the
//! remote listener, advertise the API on the local network when configured,
//! and on SIGTERM or SIGINT send the advertisement's goodbye first, stop the
//! replication engine and then the swarm, close the WebSockets, drain the
//! listeners, write the census's partial row and release the directory. Readiness is the first
//! `GET /settings` answered.

use std::sync::Arc;

use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::watch;

use crate::api::{App, Listener, Server};
use crate::cli::{failed, locked, Failure};
use crate::config::NodeConfig;
use crate::local_network_advertisement::LocalNetworkAdvertisement;
use crate::peer::census::{observe, Census, NetworkObservations, SAMPLE_INTERVAL_MS};
use crate::peer::{OpenError, Peer};

pub async fn serve(config: NodeConfig) -> Result<(), Failure> {
    let started = std::time::Instant::now();
    let mut terminate = signal(SignalKind::terminate()).map_err(|error| failed(error.to_string()))?;
    let mut interrupt = signal(SignalKind::interrupt()).map_err(|error| failed(error.to_string()))?;
    let data_dir = config.peer.data_dir.clone();
    let index_dir = config.peer.index_dir.clone();
    let census_on = config.peer.census;
    let peer_config = config.peer.clone();
    let peer = tokio::task::spawn_blocking(move || Peer::open(peer_config))
        .await
        .map_err(|error| failed(error.to_string()))?
        .map_err(|error| match error {
            OpenError::Locked(message) => locked(message),
            OpenError::Failed(message) => failed(message),
        })?;
    let peer = Arc::new(peer);
    let network = match &config.peer.network {
        Some(network_config) => {
            let keypair = peer
                .peer_keypair()
                .ok_or_else(|| failed("a networked peer opened without a peer key".to_owned()))?;
            let blocks =
                crate::store::Blockstore::open(peer.blocks_dir()).map_err(|error| failed(error.to_string()))?;
            let network = crate::net::start(network_config, keypair, Arc::new(blocks))
                .map_err(|error| failed(format!("the network did not start: {error}")))?;
            let network = Arc::new(network);
            peer.attach_network(Arc::clone(&network));
            let replication = crate::replication::Replication::start(Arc::clone(&peer), Arc::clone(&network));
            peer.attach_replication(Arc::clone(&replication));
            Some((network, replication))
        }
        None => None,
    };
    // The config refuses a census without a network.
    let census = match (&network, census_on) {
        (Some((network, _)), true) => {
            let census = Census::start(
                data_dir.join("census"),
                Arc::new(NetworkObservations(Arc::clone(network))),
            )
            .map_err(|error| failed(format!("the census did not start: {error}")))?;
            let census = Arc::new(census);
            let observer = observe(Arc::clone(&census), network, &peer.board());
            Some((census, observer))
        }
        _ => None,
    };
    let app = App::new(
        Arc::clone(&peer),
        census.as_ref().map(|(census, _)| Arc::clone(census)),
        config.cors_origins.clone(),
        config.managed_label_libraries.clone(),
        data_dir.join("access-tokens.json"),
    );
    let (stop, stopping) = watch::channel(false);
    let local = Server::bind(
        Arc::clone(&app),
        Listener { requires_token: false },
        &config.host,
        config.port,
        stopping.clone(),
    )
    .await
    .map_err(|error| failed(format!("the API did not bind {}:{}: {error}", config.host, config.port)))?;
    let index = index_dir
        .map(|dir| format!(", index {}", dir.display()))
        .unwrap_or_default();
    println!(
        "record-node listening on http://{}:{}/api (data {}{index}) after {:.1} s",
        config.host,
        local.address.port(),
        data_dir.display(),
        started.elapsed().as_secs_f64()
    );

    // A bind failure here leaves the loopback API serving.
    let mut remote = None;
    let mut watcher = None;
    if let Some(listener) = &config.remote_listener {
        match Server::bind(
            Arc::clone(&app),
            Listener { requires_token: true },
            &listener.host,
            listener.port,
            stopping.clone(),
        )
        .await
        {
            Ok(server) => {
                println!(
                    "record-node remote listener on http://{}:{}/api (bearer token required, tokens {})",
                    listener.host,
                    server.address.port(),
                    data_dir.join("access-tokens.json").display()
                );
                watcher = Some(app.watch_tokens());
                remote = Some(server);
            }
            Err(error) => eprintln!(
                "remote listener on {}:{} failed to start: {error}",
                listener.host, listener.port
            ),
        }
    }
    // A failure here, such as node_url naming an address this host no
    // longer holds, leaves the node serving unadvertised.
    let mut advertisement = None;
    if config.local_network_advertisement {
        if let Some(node_url) = &config.node_url {
            let peer_id = peer.settings()["peer_id"].as_str().unwrap_or_default().to_owned();
            match LocalNetworkAdvertisement::start(node_url, &peer_id) {
                Ok(started) => {
                    println!("record-node advertising {node_url} on the local network as _record-api._tcp");
                    advertisement = Some(started);
                }
                Err(error) => eprintln!("local network advertisement of {node_url} failed to start: {error}"),
            }
        }
    }
    let sampler = census.as_ref().map(|(census, _)| {
        let census = Arc::clone(census);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_millis(SAMPLE_INTERVAL_MS));
            interval.tick().await;
            loop {
                interval.tick().await;
                census.tick();
            }
        })
    });

    let signal_name = tokio::select! {
        _ = terminate.recv() => "SIGTERM",
        _ = interrupt.recv() => "SIGINT",
    };
    println!("{signal_name}: stopping");
    // The goodbye goes first, so clients drop the node before its API closes.
    if let Some(advertisement) = advertisement {
        advertisement.stop().await;
    }
    if let Some((network, replication)) = &network {
        replication.stop().await;
        network.shutdown().await;
    }
    if let Some(watcher) = watcher {
        watcher.abort();
    }
    if let Some(sampler) = sampler {
        sampler.abort();
    }
    app.close_sockets().await;
    let _ = stop.send(true);
    local.stopped().await;
    if let Some(remote) = remote {
        remote.stopped().await;
    }
    if let Some((census, observer)) = census {
        observer.abort();
        census.stop().await;
    }
    drop(app);
    // The last holder of the peer drops it here, releasing the lock.
    drop(peer);
    Ok(())
}
