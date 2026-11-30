//! Spike-only CLI that exercises interop against a running TypeScript
//! record-node. Each command prints one PASS or FAIL line on stdout and its
//! details on stderr. Retired at the light-node phase.

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use libp2p::Multiaddr;
use record_core::content_id::{parse_base58btc, to_base58btc};
use record_core::message::ReplicationMessage;
use record_core::unixfs::import_file;
use record_node::net::files::fetch_file;
use record_node::net::gossip::strict_sign_message_id;
use record_node::net::identity::load_or_create_peer_key;
use record_node::net::replication::{replicate_index_only, ReplicationOptions};
use record_node::net::session::{GossipMessage, Session};
use std::path::PathBuf;
use std::time::Duration;

#[derive(Parser)]
#[command(about = "Interop checks against a TypeScript record-node")]
struct Cli {
    /// Ed25519 peer key file; created on first use.
    #[arg(long, global = true, default_value = "record-interop.key")]
    key_file: PathBuf,
    /// Seconds to wait for each network step.
    #[arg(long, global = true, default_value_t = 60)]
    timeout: u64,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Print this peer's id, creating the key if needed.
    PeerId,
    /// Connect, subscribe to a library topic and receive the node's heads.
    Connect {
        #[arg(long)]
        peer: Multiaddr,
        #[arg(long)]
        library: String,
    },
    /// Publish one message on a topic.
    Publish {
        #[arg(long)]
        peer: Multiaddr,
        #[arg(long)]
        topic: String,
        #[arg(long)]
        data: String,
    },
    /// Receive one message on a topic from a peer other than the node.
    Listen {
        #[arg(long)]
        peer: Multiaddr,
        #[arg(long)]
        topic: String,
    },
    /// Write a message received from the node and one this peer signed, with their ids.
    ExportMessage {
        #[arg(long)]
        peer: Multiaddr,
        #[arg(long)]
        library: String,
        #[arg(long)]
        out: PathBuf,
    },
    /// Replicate a library as index_only.
    Replicate {
        #[arg(long)]
        peer: Multiaddr,
        #[arg(long)]
        library: String,
        #[arg(long)]
        entry_limit: Option<usize>,
    },
    /// Fetch a UnixFS audio blob and check it re-imports to the same CID.
    FetchAudio {
        #[arg(long)]
        peer: Multiaddr,
        #[arg(long)]
        cid: String,
        #[arg(long)]
        out: PathBuf,
    },
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()))
        .with_writer(std::io::stderr)
        .init();
    let cli = Cli::parse();
    let name = command_name(&cli.command);
    match run(cli).await {
        Ok(summary) => println!("PASS {name}: {summary}"),
        Err(error) => {
            println!("FAIL {name}: {error:#}");
            std::process::exit(1);
        }
    }
}

fn command_name(command: &Command) -> &'static str {
    match command {
        Command::PeerId => "peer-id",
        Command::Connect { .. } => "connect",
        Command::Publish { .. } => "publish",
        Command::Listen { .. } => "listen",
        Command::ExportMessage { .. } => "export-message",
        Command::Replicate { .. } => "replicate",
        Command::FetchAudio { .. } => "fetch-audio",
    }
}

async fn run(cli: Cli) -> Result<String> {
    let keypair = load_or_create_peer_key(&cli.key_file)?;
    let timeout = Duration::from_secs(cli.timeout);
    if let Command::PeerId = cli.command {
        return Ok(keypair.public().to_peer_id().to_string());
    }
    let mut session = Session::new(&keypair)?;
    match cli.command {
        Command::PeerId => unreachable!(),
        Command::Connect { peer, library } => {
            let node = session.connect(&peer, timeout).await?;
            let info = session.identify_info(&node).cloned().context("identify info")?;
            let topic = session.join_peer_topic(&library, &node, timeout).await?;
            let heads = loop {
                let message = session.next_message(&topic, timeout).await.context("heads message")?;
                if message.source != Some(node) {
                    continue;
                }
                match ReplicationMessage::from_json_bytes(&message.data) {
                    Ok(ReplicationMessage::Heads { heads, .. }) => break heads,
                    Err(error) => eprintln!("skipping a non-heads message: {error}"),
                }
            };
            eprintln!("local peer {}", session.local_peer_id());
            eprintln!("node agent {}", info.agent_version);
            eprintln!("node protocols {:?}", info.protocols);
            Ok(format!(
                "connected to {node} as {}, joined {library}, received {} heads",
                session.local_peer_id(),
                heads.len()
            ))
        }
        Command::Publish { peer, topic, data } => {
            let node = session.connect(&peer, timeout).await?;
            let topic_hash = session.subscribe(&topic)?;
            session.wait_for_topic_peer(&topic_hash, &node, timeout).await?;
            // Let the mesh form before publishing so the node forwards to its own mesh.
            session.pump(Duration::from_secs(3)).await;
            let message_id = session.publish(&topic, data.into_bytes(), timeout).await?;
            session.pump(Duration::from_secs(3)).await;
            Ok(format!(
                "published message {} from {}",
                hex::encode(message_id),
                session.local_peer_id()
            ))
        }
        Command::Listen { peer, topic } => {
            let node = session.connect(&peer, timeout).await?;
            let topic_hash = session.subscribe(&topic)?;
            let message = loop {
                let message = session.next_message(&topic_hash, timeout).await?;
                if message.source != Some(node) {
                    break message;
                }
            };
            let source = message.source.map(|source| source.to_string()).unwrap_or_default();
            Ok(format!(
                "received {:?} from {source} via {} with id {}",
                String::from_utf8_lossy(&message.data),
                message.propagation_source,
                hex::encode(&message.message_id)
            ))
        }
        Command::ExportMessage { peer, library, out } => {
            let node = session.connect(&peer, timeout).await?;
            let topic = session.join_peer_topic(&library, &node, timeout).await?;
            let received = session
                .next_message(&topic, timeout)
                .await
                .context("message from the node")?;
            let data = br#"{"type":"heads","heads":[]}"#.to_vec();
            let published_id = session.publish(&library, data.clone(), timeout).await?;
            let local = session.local_peer_id();
            // The sequence number of our own message is the tail of its StrictSign id.
            let sequence_number = u64::from_be_bytes(published_id[published_id.len() - 8..].try_into()?);
            let own = GossipMessage {
                propagation_source: local,
                source: Some(local),
                sequence_number: Some(sequence_number),
                topic: topic.clone(),
                data,
                message_id: published_id,
            };
            let export =
                serde_json::json!({ "messages": [message_json("node", &received), message_json("rust", &own)] });
            std::fs::write(&out, serde_json::to_string_pretty(&export)?)?;
            for message in [&received, &own] {
                let source = message.source.context("message has no source")?;
                let expected = strict_sign_message_id(&source, message.sequence_number.context("no sequence number")?);
                if expected.as_deref() != Some(message.message_id.as_slice()) {
                    bail!("message id from {source} is not the StrictSign id");
                }
            }
            Ok(format!(
                "wrote {} with the node's and this peer's message ids",
                out.display()
            ))
        }
        Command::Replicate {
            peer,
            library,
            entry_limit,
        } => {
            let node = session.connect(&peer, timeout).await?;
            let options = ReplicationOptions {
                entry_limit,
                heads_timeout: timeout,
                fetch_timeout: timeout,
            };
            let started = std::time::Instant::now();
            let report = replicate_index_only(&mut session, &node, &library, &options).await?;
            eprintln!("{report:#?}");
            if report.signature_failures > 0 {
                bail!("{} entries failed signature verification", report.signature_failures);
            }
            Ok(format!(
                "verified {} entries ({} PUT, {} DEL){}, fetched {} payloads, {} live keys, {} heads, in {:.1}s",
                report.entries_verified,
                report.put_entries,
                report.del_entries,
                if report.stopped_at_entry_limit {
                    ", stopped at the entry limit"
                } else {
                    ""
                },
                report.payloads_fetched,
                report.live_keys,
                report.heads.len(),
                started.elapsed().as_secs_f64()
            ))
        }
        Command::FetchAudio { peer, cid, out } => {
            session.connect(&peer, timeout).await?;
            let root = parse_base58btc(&cid)?;
            let started = std::time::Instant::now();
            let bytes = fetch_file(&mut session, root, timeout).await?;
            std::fs::write(&out, &bytes)?;
            let reimported = to_base58btc(&import_file(&bytes).root);
            if reimported != cid {
                bail!("fetched {} bytes re-import to {reimported}, not {cid}", bytes.len());
            }
            Ok(format!(
                "fetched {} bytes in {:.1}s; re-import yields {cid}",
                bytes.len(),
                started.elapsed().as_secs_f64()
            ))
        }
    }
}

fn message_json(origin: &str, message: &GossipMessage) -> serde_json::Value {
    serde_json::json!({
        "origin": origin,
        "from": message.source.map(|source| source.to_string()),
        "sequence_number": message.sequence_number.map(|number| number.to_string()),
        "topic": message.topic.to_string(),
        "data": String::from_utf8_lossy(&message.data),
        "rust_message_id_hex": hex::encode(&message.message_id),
    })
}
