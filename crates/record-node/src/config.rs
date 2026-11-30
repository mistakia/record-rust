//! The node contract's configuration (record-docs `conformance/README.md`,
//! the node contract): a JSON object named by `--config` or `RECORD_CONFIG`,
//! under the `--port` and `--data-dir` overrides, over the defaults. The key
//! set and every check are record-node 908a4fb's (`src/config.ts`,
//! `src/peer/config.ts`, `src/adapter/libp2p/config.ts`): an unknown key at
//! any level, or a value of the wrong type or range, refuses the start. The
//! network keys are accepted and validated even while this node runs no
//! libp2p swarm, so a config canonical or the desktop application writes
//! starts unchanged.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::PathBuf;

use record_core::access_control::parse_library_address;
use serde_json::{Map, Value};

pub const DEFAULT_PORT: u16 = 3000;
pub const DEFAULT_HOST: &str = "127.0.0.1";
pub const HEADS_INTERVAL_FLOOR_MS: u64 = 1000;
pub const ANNOUNCE_INTERVAL_FLOOR_MS: u64 = 5000;
const MAX_SAFE_INTEGER: f64 = 9_007_199_254_740_991.0;

/// A config the node refuses; the start exits 1.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct ConfigError(pub String);

fn refuse<T>(message: impl Into<String>) -> Result<T, ConfigError> {
    Err(ConfigError(message.into()))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteListener {
    pub host: String,
    pub port: u16,
}

#[derive(Clone, Debug, PartialEq)]
pub struct NodeConfig {
    pub port: u16,
    pub host: String,
    /// The origins a browser page may call the API from; empty admits none.
    pub cors_origins: Vec<String>,
    pub remote_listener: Option<RemoteListener>,
    /// Label libraries the node manages, each with the id of the one access
    /// token allowed to write labels to it.
    pub managed_label_libraries: BTreeMap<String, String>,
    pub node_url: Option<String>,
    pub local_network_advertisement: bool,
    pub peer: PeerConfig,
}

#[derive(Clone, Debug, PartialEq)]
pub struct PeerConfig {
    pub data_dir: PathBuf,
    pub index_dir: Option<PathBuf>,
    pub ffmpeg_path: String,
    pub fpcalc_path: String,
    pub ytdlp_path: Option<String>,
    pub allow_toolchain_mismatch: bool,
    pub ingest_prepare_concurrency: u64,
    pub traversal_concurrency: u64,
    pub traversal_timeout_ms: u64,
    pub audio_fetch_timeout_ms: u64,
    pub audio_cache_max_bytes: u64,
    pub blob_fetch_timeout_ms: u64,
    pub heads_interval_ms: u64,
    pub announce_interval_ms: u64,
    pub announce: bool,
    /// The §5.5.1 network, or `None` for `"network": false`.
    pub network: Option<NetworkConfig>,
    pub census: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetworkMode {
    Public,
    Masked,
    Relayed,
}

impl NetworkMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Masked => "masked",
            Self::Relayed => "relayed",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "public" => Self::Public,
            "masked" => Self::Masked,
            "relayed" => Self::Relayed,
            _ => return None,
        })
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct MainlineRendezvous {
    pub dht_bootstrap: Option<Vec<String>>,
    pub port: u16,
    pub lookup_interval_ms: u64,
    pub dial_private: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct NetworkConfig {
    pub mode: NetworkMode,
    pub listen: Vec<String>,
    pub announce_addresses: Vec<String>,
    pub bootstrap: Vec<String>,
    pub mdns: bool,
    pub dht: bool,
    pub upnp: bool,
    pub mainline_rendezvous: Option<MainlineRendezvous>,
    /// `Some` runs a relay server; the list, when non-empty, limits it to
    /// these peers.
    pub relay_server: Option<Vec<String>>,
    pub relay_address: Option<String>,
    pub tor_socks_address: Option<String>,
    pub peer_allowlist: Option<Vec<String>>,
}

const NODE_KEYS: [&str; 10] = [
    "port",
    "host",
    "cors_origins",
    "remote_listener",
    "managed_label_libraries",
    "node_url",
    "local_network_advertisement",
    "data_dir",
    "index_dir",
    "ytdlp_path",
];

const PEER_KEYS: [&str; 14] = [
    "ffmpeg_path",
    "fpcalc_path",
    "allow_toolchain_mismatch",
    "ingest_prepare_concurrency",
    "traversal_concurrency",
    "traversal_timeout_ms",
    "audio_fetch_timeout_ms",
    "audio_cache_max_bytes",
    "blob_fetch_timeout_ms",
    "heads_interval_ms",
    "announce_interval_ms",
    "announce",
    "network",
    "census",
];

const NETWORK_KEYS: [&str; 12] = [
    "mode",
    "listen",
    "announce_addresses",
    "bootstrap",
    "mdns",
    "dht",
    "upnp",
    "mainline_rendezvous",
    "relay_server",
    "relay_address",
    "tor",
    "peer_allowlist",
];

/// Where the CLI found its settings: the flags it was given and the
/// environment's `RECORD_CONFIG` and home directory.
#[derive(Clone, Debug, Default)]
pub struct ConfigSources {
    pub config_path: Option<PathBuf>,
    pub port: Option<String>,
    pub data_dir: Option<PathBuf>,
    pub env_config: Option<PathBuf>,
    pub home: Option<PathBuf>,
}

pub fn load_config(sources: &ConfigSources) -> Result<NodeConfig, ConfigError> {
    let file = match sources.config_path.as_ref().or(sources.env_config.as_ref()) {
        None => Map::new(),
        Some(path) => read_config_file(path)?,
    };
    resolve_config(file, sources)
}

fn read_config_file(path: &std::path::Path) -> Result<Map<String, Value>, ConfigError> {
    let text = std::fs::read_to_string(path).map_err(|error| ConfigError(format!("{}: {error}", path.display())))?;
    let value: Value =
        serde_json::from_str(&text).map_err(|error| ConfigError(format!("{} is not JSON: {error}", path.display())))?;
    let Value::Object(map) = value else {
        return refuse(format!("{} must hold a JSON object", path.display()));
    };
    let unknown: Vec<&str> = map
        .keys()
        .map(String::as_str)
        .filter(|key| !NODE_KEYS.contains(key) && !PEER_KEYS.contains(key))
        .collect();
    if !unknown.is_empty() {
        return refuse(format!("{} has unknown keys: {}", path.display(), unknown.join(", ")));
    }
    Ok(map)
}

/// A present JSON value that is not `null`, as JavaScript's `??` sees it.
fn given<'a>(map: &'a Map<String, Value>, key: &str) -> Option<&'a Value> {
    map.get(key).filter(|value| !value.is_null())
}

/// JavaScript's `Number(text)` for the decimal forms a port takes.
fn number_of_text(text: &str) -> Option<f64> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Some(0.0);
    }
    trimmed.parse::<f64>().ok().filter(|number| number.is_finite())
}

fn safe_integer(value: &Value) -> Option<i64> {
    let number = value.as_f64()?;
    (number.fract() == 0.0 && number.abs() <= MAX_SAFE_INTEGER).then_some(number as i64)
}

fn port_of(value: &Value) -> Result<u16, ConfigError> {
    let number = match value {
        Value::String(text) => number_of_text(text),
        Value::Number(_) => value.as_f64(),
        _ => None,
    };
    match number {
        Some(port) if port.fract() == 0.0 && (0.0..=65535.0).contains(&port) => Ok(port as u16),
        _ => refuse(format!("port must be 0-65535, not {}", display(value))),
    }
}

fn display(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

fn string_list(value: &Value) -> Option<Vec<String>> {
    value
        .as_array()?
        .iter()
        .map(|item| item.as_str().map(str::to_owned))
        .collect()
}

fn resolve_config(file: Map<String, Value>, sources: &ConfigSources) -> Result<NodeConfig, ConfigError> {
    let node_url = node_url_of(file.get("node_url"))?;
    let port = match &sources.port {
        Some(port) => port_of(&Value::String(port.clone()))?,
        None => match given(&file, "port") {
            Some(port) => port_of(port)?,
            None => DEFAULT_PORT,
        },
    };
    let host = match file.get("host") {
        Some(Value::String(host)) => host.clone(),
        _ => DEFAULT_HOST.to_owned(),
    };
    let local_network_advertisement =
        local_network_advertisement_of(file.get("local_network_advertisement"), node_url.as_deref())?;
    Ok(NodeConfig {
        port,
        host,
        cors_origins: cors_origins_of(file.get("cors_origins"))?,
        remote_listener: remote_listener_of(file.get("remote_listener"))?,
        managed_label_libraries: managed_label_libraries_of(file.get("managed_label_libraries"))?,
        node_url,
        local_network_advertisement,
        peer: resolve_peer_config(&file, sources)?,
    })
}

fn cors_origins_of(value: Option<&Value>) -> Result<Vec<String>, ConfigError> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let Some(origins) = string_list(value) else {
        return refuse("cors_origins must be an array of origin strings");
    };
    if origins.iter().any(|origin| origin == "null") {
        return refuse("cors_origins may not allow the origin null");
    }
    Ok(origins)
}

fn remote_listener_of(value: Option<&Value>) -> Result<Option<RemoteListener>, ConfigError> {
    let Some(value) = value else {
        return Ok(None);
    };
    let Value::Object(map) = value else {
        return refuse("remote_listener must be an object of host and port");
    };
    let unknown: Vec<&str> = map
        .keys()
        .map(String::as_str)
        .filter(|key| *key != "host" && *key != "port")
        .collect();
    if !unknown.is_empty() {
        return refuse(format!("remote_listener has unknown keys: {}", unknown.join(", ")));
    }
    let host = match map.get("host") {
        Some(Value::String(host)) if !host.is_empty() => host.clone(),
        _ => return refuse("remote_listener.host must be a host string"),
    };
    let port = match map.get("port") {
        Some(port @ Value::Number(_)) => port_of(port)?,
        _ => return refuse("remote_listener.port must be a number"),
    };
    Ok(Some(RemoteListener { host, port }))
}

fn managed_label_libraries_of(value: Option<&Value>) -> Result<BTreeMap<String, String>, ConfigError> {
    let Some(value) = value else {
        return Ok(BTreeMap::new());
    };
    let Value::Object(map) = value else {
        return refuse("managed_label_libraries must map library addresses to access-token ids");
    };
    let mut managed = BTreeMap::new();
    for (address, token_id) in map {
        if parse_library_address(address).is_err() {
            return refuse(format!(
                "managed_label_libraries names an invalid library address: {address}"
            ));
        }
        match token_id.as_str() {
            Some(id) if id.len() == 12 && id.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')) => {
                managed.insert(address.clone(), id.to_owned());
            }
            _ => return refuse(format!("managed_label_libraries[{address}] must be an access-token id")),
        }
    }
    Ok(managed)
}

/// An absolute http or https URL with an explicit port and nothing past the
/// authority, returned as its origin.
fn node_url_of(value: Option<&Value>) -> Result<Option<String>, ConfigError> {
    let Some(value) = value else {
        return Ok(None);
    };
    let Some(text) = value.as_str() else {
        return refuse("node_url must be a URL string");
    };
    let Ok(url) = url::Url::parse(text) else {
        return refuse(format!("node_url is not a URL: {text}"));
    };
    if url.scheme() != "http" && url.scheme() != "https" {
        return refuse(format!("node_url must be http or https, not {}:", url.scheme()));
    }
    if url.port().is_none() {
        return refuse(format!("node_url must name a port: {text}"));
    }
    if url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return refuse(format!(
            "node_url must have no path, query, fragment or credentials: {text}"
        ));
    }
    Ok(Some(url.origin().ascii_serialization()))
}

fn local_network_advertisement_of(value: Option<&Value>, node_url: Option<&str>) -> Result<bool, ConfigError> {
    let Some(value) = value else {
        return Ok(false);
    };
    let Some(advertise) = value.as_bool() else {
        return refuse("local_network_advertisement must be true or false");
    };
    let ipv4_host = node_url
        .and_then(|url| url::Url::parse(url).ok())
        .is_some_and(|url| matches!(url.host(), Some(url::Host::Ipv4(_))));
    if advertise && !ipv4_host {
        return refuse("local_network_advertisement requires a node_url whose host is an IPv4 address");
    }
    Ok(advertise)
}

fn non_empty_string(map: &Map<String, Value>, key: &str, default: &str) -> Result<String, ConfigError> {
    match map.get(key) {
        None => Ok(default.to_owned()),
        Some(Value::String(text)) if !text.is_empty() => Ok(text.clone()),
        Some(_) => refuse(format!("{key} must be a non-empty string")),
    }
}

fn optional_string(map: &Map<String, Value>, key: &str) -> Result<Option<String>, ConfigError> {
    match map.get(key) {
        None => Ok(None),
        Some(Value::String(text)) => Ok(Some(text.clone())),
        Some(_) => refuse(format!("{key} must be a string")),
    }
}

fn boolean(map: &Map<String, Value>, key: &str, default: bool) -> Result<bool, ConfigError> {
    match map.get(key) {
        None => Ok(default),
        Some(Value::Bool(flag)) => Ok(*flag),
        Some(_) => refuse(format!("{key} must be true or false")),
    }
}

fn positive_integer(map: &Map<String, Value>, key: &str, default: u64) -> Result<u64, ConfigError> {
    let Some(value) = map.get(key) else {
        return Ok(default);
    };
    match safe_integer(value) {
        Some(number) if number > 0 => Ok(number as u64),
        _ => refuse(format!("{key} must be a positive integer, not {}", display(value))),
    }
}

fn resolve_peer_config(file: &Map<String, Value>, sources: &ConfigSources) -> Result<PeerConfig, ConfigError> {
    // --data-dir, then the file's data_dir, then ~/.record; a null in the
    // file falls through as JavaScript's ?? does.
    let data_dir = match (&sources.data_dir, file.get("data_dir")) {
        (Some(dir), _) => dir.clone(),
        (None, None | Some(Value::Null)) => sources
            .home
            .clone()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(".record"),
        (None, Some(Value::String(dir))) => PathBuf::from(dir),
        (None, Some(_)) => return refuse("data_dir must be a string"),
    };
    let config = PeerConfig {
        data_dir,
        index_dir: optional_string(file, "index_dir")?.map(PathBuf::from),
        ffmpeg_path: non_empty_string(file, "ffmpeg_path", "ffmpeg")?,
        fpcalc_path: non_empty_string(file, "fpcalc_path", "fpcalc")?,
        ytdlp_path: optional_string(file, "ytdlp_path")?,
        allow_toolchain_mismatch: boolean(file, "allow_toolchain_mismatch", false)?,
        announce: boolean(file, "announce", true)?,
        census: boolean(file, "census", false)?,
        ingest_prepare_concurrency: positive_integer(file, "ingest_prepare_concurrency", 8)?,
        traversal_concurrency: positive_integer(file, "traversal_concurrency", 4)?,
        traversal_timeout_ms: positive_integer(file, "traversal_timeout_ms", 30_000)?,
        audio_fetch_timeout_ms: positive_integer(file, "audio_fetch_timeout_ms", 30_000)?,
        audio_cache_max_bytes: positive_integer(file, "audio_cache_max_bytes", 512 * 1024 * 1024)?,
        blob_fetch_timeout_ms: positive_integer(file, "blob_fetch_timeout_ms", 10 * 60_000)?,
        heads_interval_ms: positive_integer(file, "heads_interval_ms", HEADS_INTERVAL_FLOOR_MS)?,
        announce_interval_ms: positive_integer(file, "announce_interval_ms", ANNOUNCE_INTERVAL_FLOOR_MS)?,
        network: match file.get("network") {
            None => Some(resolve_network_config(&Value::Object(Map::new()))?),
            Some(network) => resolve_network(network)?,
        },
    };
    if config.heads_interval_ms < HEADS_INTERVAL_FLOOR_MS {
        return refuse(format!("heads_interval_ms must be at least {HEADS_INTERVAL_FLOOR_MS}"));
    }
    if config.announce_interval_ms < ANNOUNCE_INTERVAL_FLOOR_MS {
        return refuse(format!(
            "announce_interval_ms must be at least {ANNOUNCE_INTERVAL_FLOOR_MS}"
        ));
    }
    if config.census && config.network.is_none() {
        return refuse("census needs a network and a data_dir");
    }
    Ok(config)
}

/// `network`: `false`, or an object resolved against its mode's defaults.
pub fn resolve_network(value: &Value) -> Result<Option<NetworkConfig>, ConfigError> {
    match value {
        Value::Bool(false) => Ok(None),
        Value::Object(_) => resolve_network_config(value).map(Some),
        _ => refuse("network must be false or an object"),
    }
}

/// A mode's default for every key the network object may set, as the JSON
/// the reference node compares a fixed key against.
fn mode_defaults(mode: NetworkMode) -> Map<String, Value> {
    let public = mode == NetworkMode::Public;
    let mut defaults = Map::new();
    defaults.insert("mode".into(), Value::from(mode.as_str()));
    defaults.insert(
        "listen".into(),
        Value::Array(if public {
            vec![Value::from("/ip4/0.0.0.0/tcp/0")]
        } else {
            vec![]
        }),
    );
    defaults.insert("announce_addresses".into(), Value::Array(vec![]));
    defaults.insert(
        "bootstrap".into(),
        Value::Array(if mode == NetworkMode::Masked {
            DEFAULT_MASKED_BOOTSTRAP
                .iter()
                .map(|address| Value::from(*address))
                .collect()
        } else {
            vec![]
        }),
    );
    defaults.insert("mdns".into(), Value::Bool(public));
    defaults.insert("dht".into(), Value::Bool(true));
    defaults.insert("upnp".into(), Value::Bool(public));
    defaults.insert(
        "mainline_rendezvous".into(),
        if public {
            serde_json::json!({ "port": 0, "lookup_interval_ms": 900_000, "dial_private": false })
        } else {
            Value::Bool(false)
        },
    );
    defaults.insert(
        "relay_server".into(),
        if public {
            serde_json::json!({ "allowed_peer_ids": [] })
        } else {
            Value::Bool(false)
        },
    );
    defaults
}

/// The nano-community VPS node a masked node bootstraps through over Tor
/// (§5.6.2); port 443 for exits that refuse 4100.
pub const DEFAULT_MASKED_BOOTSTRAP: [&str; 2] = [
    "/ip4/178.18.253.104/tcp/4100/p2p/12D3KooWQLvRR8WUAsgQWaduVRtSwKTheBtGCnNtm9QF1ZNvFvy5",
    "/ip4/178.18.253.104/tcp/443/p2p/12D3KooWQLvRR8WUAsgQWaduVRtSwKTheBtGCnNtm9QF1ZNvFvy5",
];

/// Keys a mode fixes: left out or repeating the mode's value, nothing else.
fn fixed_by_mode(mode: NetworkMode) -> &'static [&'static str] {
    match mode {
        NetworkMode::Public => &["relay_address", "tor"],
        NetworkMode::Masked => &[
            "listen",
            "announce_addresses",
            "mdns",
            "upnp",
            "mainline_rendezvous",
            "relay_server",
            "relay_address",
        ],
        NetworkMode::Relayed => &[
            "listen",
            "announce_addresses",
            "mdns",
            "upnp",
            "mainline_rendezvous",
            "relay_server",
            "tor",
        ],
    }
}

/// host:port with an IP or hostname host; IPv6 in brackets.
pub fn parse_host_port(text: &str) -> Option<(String, u16)> {
    let (host, port) = if let Some(rest) = text.strip_prefix('[') {
        let (host, port) = rest.split_once("]:")?;
        if !matches!(host.parse::<IpAddr>(), Ok(IpAddr::V6(_))) {
            return None;
        }
        (host, port)
    } else {
        let (host, port) = text.rsplit_once(':')?;
        if host.is_empty() || host.contains([':', '[', ']']) {
            return None;
        }
        (host, port)
    };
    if port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let port: u32 = port.parse().ok()?;
    (1..=65535).contains(&port).then(|| (host.to_owned(), port as u16))
}

fn multiaddr_list(resolved: &Map<String, Value>, field: &str) -> Result<Vec<String>, ConfigError> {
    let Some(list) = resolved.get(field).and_then(string_list) else {
        return refuse(format!("network.{field} must be an array of multiaddr strings"));
    };
    if let Some(bad) = list
        .iter()
        .find(|address| address.parse::<libp2p::Multiaddr>().is_err())
    {
        return refuse(format!("network.{field} holds an invalid multiaddr: {bad}"));
    }
    Ok(list)
}

fn resolve_mainline_rendezvous(value: &Value) -> Result<Option<MainlineRendezvous>, ConfigError> {
    let map = match value {
        Value::Bool(false) => return Ok(None),
        Value::Bool(true) => Map::new(),
        Value::Object(map) => map.clone(),
        _ => return refuse("network.mainline_rendezvous must be true, false, or an object"),
    };
    let unknown: Vec<&str> = map
        .keys()
        .map(String::as_str)
        .filter(|key| !["dht_bootstrap", "port", "lookup_interval_ms", "dial_private"].contains(key))
        .collect();
    if !unknown.is_empty() {
        return refuse(format!(
            "network.mainline_rendezvous has unknown keys: {}",
            unknown.join(", ")
        ));
    }
    let dht_bootstrap = match map.get("dht_bootstrap") {
        None => None,
        Some(value) => match string_list(value) {
            Some(list) if list.iter().all(|entry| parse_host_port(entry).is_some()) => Some(list),
            _ => return refuse("network.mainline_rendezvous.dht_bootstrap must be an array of host:port strings"),
        },
    };
    let dial_private = match map.get("dial_private") {
        None => false,
        Some(Value::Bool(flag)) => *flag,
        Some(_) => return refuse("network.mainline_rendezvous.dial_private must be true or false"),
    };
    let port = match map.get("port") {
        None => 0,
        Some(value) => match safe_integer(value) {
            Some(port) if (0..=65535).contains(&port) => port as u16,
            _ => return refuse("network.mainline_rendezvous.port must be 0-65535"),
        },
    };
    let lookup_interval_ms = match map.get("lookup_interval_ms") {
        None => 900_000,
        Some(value) => match safe_integer(value) {
            Some(interval) if interval >= 60_000 => interval as u64,
            _ => return refuse("network.mainline_rendezvous.lookup_interval_ms must be an integer of at least 60000"),
        },
    };
    Ok(Some(MainlineRendezvous {
        dht_bootstrap,
        port,
        lookup_interval_ms,
        dial_private,
    }))
}

fn resolve_relay_server(value: &Value) -> Result<Option<Vec<String>>, ConfigError> {
    let map = match value {
        Value::Bool(false) => return Ok(None),
        Value::Bool(true) => return Ok(Some(Vec::new())),
        Value::Object(map) => map,
        _ => return refuse("network.relay_server must be true, false, or an object"),
    };
    let unknown: Vec<&str> = map
        .keys()
        .map(String::as_str)
        .filter(|key| *key != "allowed_peer_ids")
        .collect();
    if !unknown.is_empty() {
        return refuse(format!("network.relay_server has unknown keys: {}", unknown.join(", ")));
    }
    match map.get("allowed_peer_ids") {
        None | Some(Value::Null) => Ok(Some(Vec::new())),
        Some(value) => match string_list(value) {
            Some(list) if list.iter().all(|peer_id| !peer_id.is_empty()) => Ok(Some(list)),
            _ => refuse("network.relay_server.allowed_peer_ids must be an array of peer ids"),
        },
    }
}

/// A base58btc peer id: an Ed25519 12D3KooW… or an RSA Qm… multihash.
fn is_peer_id(text: &str) -> bool {
    let rest = text.strip_prefix("12D3KooW").or_else(|| text.strip_prefix("Qm"));
    rest.is_some_and(|rest| {
        !rest.is_empty()
            && rest
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() && !matches!(byte, b'0' | b'O' | b'I' | b'l'))
    })
}

fn resolve_tor(value: Option<&Value>) -> Result<Option<String>, ConfigError> {
    let Some(value) = value else {
        return Ok(None);
    };
    let Value::Object(map) = value else {
        return refuse("network.tor must be an object");
    };
    let unknown: Vec<&str> = map
        .keys()
        .map(String::as_str)
        .filter(|key| *key != "socks_address")
        .collect();
    if !unknown.is_empty() {
        return refuse(format!("network.tor has unknown keys: {}", unknown.join(", ")));
    }
    match map.get("socks_address").and_then(Value::as_str) {
        Some(address) if parse_host_port(address).is_some() => Ok(Some(address.to_owned())),
        _ => refuse("network.tor.socks_address must be a host:port string"),
    }
}

/// /ip4, /ip6 or /dns* with /tcp/<port>/p2p/<relay peer id>.
fn is_relay_address(text: &str) -> bool {
    let parts: Vec<&str> = text.split('/').collect();
    parts.len() == 7
        && parts[0].is_empty()
        && ["ip4", "ip6", "dns", "dns4", "dns6"].contains(&parts[1])
        && !parts[2].is_empty()
        && parts[3] == "tcp"
        && (1..=5).contains(&parts[4].len())
        && parts[4].bytes().all(|byte| byte.is_ascii_digit())
        && parts[5] == "p2p"
        && !parts[6].is_empty()
}

/// The JSON a key compares as, as the reference node compares a fixed key.
fn as_json(value: &Value) -> String {
    serde_json::to_string(value).expect("json serialises")
}

pub fn resolve_network_config(network: &Value) -> Result<NetworkConfig, ConfigError> {
    let Value::Object(given_keys) = network else {
        return refuse("network must be false or an object");
    };
    let unknown: Vec<&str> = given_keys
        .keys()
        .map(String::as_str)
        .filter(|key| !NETWORK_KEYS.contains(key))
        .collect();
    if !unknown.is_empty() {
        return refuse(format!("network has unknown keys: {}", unknown.join(", ")));
    }
    let mode = match given(given_keys, "mode") {
        None => NetworkMode::Public,
        Some(Value::String(text)) => match NetworkMode::parse(text) {
            Some(mode) => mode,
            None => return refuse("network.mode must be one of public, masked, relayed"),
        },
        Some(_) => return refuse("network.mode must be one of public, masked, relayed"),
    };
    let defaults = mode_defaults(mode);
    let mut resolved = defaults.clone();
    for (key, value) in given_keys {
        resolved.insert(key.clone(), value.clone());
    }
    let listen = multiaddr_list(&resolved, "listen")?;
    let announce_addresses = multiaddr_list(&resolved, "announce_addresses")?;
    let bootstrap = multiaddr_list(&resolved, "bootstrap")?;
    let flag = |field: &str| match resolved.get(field) {
        Some(Value::Bool(flag)) => Ok(*flag),
        _ => refuse(format!("network.{field} must be true or false")),
    };
    let (mdns, dht, upnp) = (flag("mdns")?, flag("dht")?, flag("upnp")?);
    let mainline_rendezvous = resolve_mainline_rendezvous(&resolved["mainline_rendezvous"])?;
    let relay_server = resolve_relay_server(&resolved["relay_server"])?;
    let tor_socks_address = resolve_tor(resolved.get("tor"))?;
    let peer_allowlist = match resolved.get("peer_allowlist") {
        None => None,
        Some(value) => match string_list(value) {
            Some(list) if list.iter().all(|peer_id| is_peer_id(peer_id)) => Some(list),
            _ => return refuse("network.peer_allowlist must be an array of peer ids"),
        },
    };
    let relay_address = match resolved.get("relay_address") {
        None => None,
        Some(Value::String(address)) if is_relay_address(address) => Some(address.clone()),
        Some(_) => {
            return refuse("network.relay_address must be /ip4, /ip6 or /dns* with /tcp/<port>/p2p/<relay peer id>")
        }
    };

    // A fixed key compares as the reference node resolves it: the
    // rendezvous and relay server as their resolved objects, the tor object
    // as {socks_address}.
    let resolved_value = |field: &str| -> Value {
        match field {
            "mainline_rendezvous" => match &mainline_rendezvous {
                None => Value::Bool(false),
                Some(rendezvous) => {
                    let mut map = Map::new();
                    map.insert("port".into(), Value::from(rendezvous.port));
                    map.insert("lookup_interval_ms".into(), Value::from(rendezvous.lookup_interval_ms));
                    map.insert("dial_private".into(), Value::Bool(rendezvous.dial_private));
                    if let Some(bootstrap) = &rendezvous.dht_bootstrap {
                        map.insert("dht_bootstrap".into(), serde_json::json!(bootstrap));
                    }
                    Value::Object(map)
                }
            },
            "relay_server" => match &relay_server {
                None => Value::Bool(false),
                Some(allowed) => serde_json::json!({ "allowed_peer_ids": allowed }),
            },
            "tor" => match &tor_socks_address {
                None => Value::Null,
                Some(address) => serde_json::json!({ "socks_address": address }),
            },
            other => resolved.get(other).cloned().unwrap_or(Value::Null),
        }
    };
    for field in fixed_by_mode(mode) {
        if !given_keys.contains_key(*field) {
            continue;
        }
        let default = defaults.get(*field).cloned().unwrap_or(Value::Null);
        if as_json(&resolved_value(field)) != as_json(&default) {
            return refuse(format!("network.{field} cannot be set in {} mode", mode.as_str()));
        }
    }
    if mode == NetworkMode::Masked && tor_socks_address.is_none() {
        return refuse("network.tor is required in masked mode");
    }
    if mode == NetworkMode::Relayed && relay_address.is_none() {
        return refuse("network.relay_address is required in relayed mode");
    }
    Ok(NetworkConfig {
        mode,
        listen,
        announce_addresses,
        bootstrap,
        mdns,
        dht,
        upnp,
        mainline_rendezvous,
        relay_server,
        relay_address,
        tor_socks_address,
        peer_allowlist,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn config(value: Value) -> Result<NodeConfig, ConfigError> {
        let Value::Object(map) = value else { panic!("an object") };
        resolve_config(
            map,
            &ConfigSources {
                data_dir: Some(PathBuf::from("/tmp/data")),
                ..ConfigSources::default()
            },
        )
    }

    fn loopback(overrides: Value) -> Value {
        let mut network = json!({
            "mode": "public", "listen": ["/ip4/127.0.0.1/tcp/0"], "announce_addresses": [], "bootstrap": [],
            "mdns": false, "dht": false, "upnp": false, "mainline_rendezvous": false, "relay_server": false
        });
        for (key, value) in overrides.as_object().unwrap() {
            network[key] = value.clone();
        }
        json!({ "network": network })
    }

    #[test]
    fn defaults_with_no_file() {
        let resolved = config(json!({})).unwrap();
        assert_eq!(resolved.port, DEFAULT_PORT);
        assert_eq!(resolved.host, DEFAULT_HOST);
        let network = resolved.peer.network.unwrap();
        assert_eq!(network.mode, NetworkMode::Public);
        assert!(network.mdns && network.dht && network.upnp);
        assert_eq!(network.relay_server, Some(Vec::new()));
    }

    #[test]
    fn network_false_and_loopback() {
        assert_eq!(config(json!({ "network": false })).unwrap().peer.network, None);
        let network = config(loopback(json!({}))).unwrap().peer.network.unwrap();
        assert_eq!(network.listen, vec!["/ip4/127.0.0.1/tcp/0"]);
        assert_eq!(network.mainline_rendezvous, None);
    }

    #[test]
    fn unknown_keys_at_every_level_are_refused() {
        for value in [
            json!({ "network": false, "remote_listener": { "host": "127.0.0.1", "port": 0, "x": 1 } }),
            loopback(json!({ "x": true })),
            loopback(json!({ "mainline_rendezvous": { "x": true } })),
            loopback(json!({ "relay_server": { "x": true } })),
            loopback(
                json!({ "mode": "masked", "listen": [], "bootstrap": [], "tor": { "socks_address": "127.0.0.1:9", "x": 1 } }),
            ),
        ] {
            assert!(config(value).is_err());
        }
    }

    #[test]
    fn masked_mode_takes_its_fixed_keys_at_their_defaults() {
        let network = config(loopback(
            json!({ "mode": "masked", "listen": [], "bootstrap": [], "dht": false, "tor": { "socks_address": "127.0.0.1:9050" } }),
        ))
        .unwrap()
        .peer
        .network
        .unwrap();
        assert_eq!(network.mode, NetworkMode::Masked);
        assert!(config(loopback(
            json!({ "mode": "masked", "tor": { "socks_address": "127.0.0.1:9050" } })
        ))
        .is_err());
        assert!(config(loopback(json!({ "mode": "masked", "listen": [], "bootstrap": [] }))).is_err());
        assert!(config(loopback(json!({ "tor": { "socks_address": "127.0.0.1:9050" } }))).is_err());
    }

    #[test]
    fn values_of_the_wrong_type_or_range_are_refused() {
        for value in [
            json!({ "network": false, "announce": "yes" }),
            json!({ "network": false, "heads_interval_ms": 10 }),
            json!({ "network": false, "port": 70000 }),
            json!({ "network": false, "cors_origins": ["null"] }),
            json!({ "network": false, "node_url": "http://127.0.0.1" }),
            json!({ "network": false, "node_url": "http://127.0.0.1:4100/path" }),
            json!({ "network": false, "managed_label_libraries": { "nope": "0123456789ab" } }),
            json!({ "network": false, "census": true }),
            json!({ "network": false, "local_network_advertisement": true }),
        ] {
            assert!(config(value.clone()).is_err(), "{value}");
        }
    }

    #[test]
    fn node_url_is_its_origin_and_host_falls_back() {
        let resolved = config(json!({ "network": false, "node_url": "http://127.0.0.1:4100/", "host": 7 })).unwrap();
        assert_eq!(resolved.node_url.as_deref(), Some("http://127.0.0.1:4100"));
        assert_eq!(resolved.host, DEFAULT_HOST);
    }

    #[test]
    fn host_port_parsing() {
        assert_eq!(parse_host_port("127.0.0.1:9050"), Some(("127.0.0.1".into(), 9050)));
        assert_eq!(parse_host_port("[::1]:9050"), Some(("::1".into(), 9050)));
        assert_eq!(parse_host_port("127.0.0.1:0"), None);
        assert_eq!(parse_host_port("::1:9050"), None);
    }
}
