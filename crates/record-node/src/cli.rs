//! The `record-node` command (§8.4.2 and the node contract):
//! `record-node [--port <n>] [--data-dir <dir>] [--config <file>]` starts the
//! node and its API, and `record-node token issue|list|revoke` manages the
//! access tokens without starting it. Exit statuses: 0 after SIGTERM or
//! SIGINT, 75 when another node holds the data directory (§8.4.6), 1 on any
//! other failure. Options parse as Node's `util.parseArgs` in strict mode
//! parses them for record-node, so an unknown or malformed option fails.

use std::ffi::OsString;
use std::path::PathBuf;

use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};

use crate::config::{load_config, ConfigSources, NodeConfig};
use crate::store::AccessTokenStore;

pub const EXIT_OK: i32 = 0;
pub const EXIT_FAILURE: i32 = 1;
/// A held data directory exits with its own status (§8.4.6).
pub const EXIT_DATA_DIR_LOCKED: i32 = 75;

pub const USAGE: &str = "usage: record-node [--port <n>] [--data-dir <dir>] [--config <file>]
       record-node token issue --label <label> [--manages <library address>] [--connect-uri] [--data-dir <dir>] [--config <file>]
       record-node token list [--data-dir <dir>] [--config <file>]
       record-node token revoke <id> [--data-dir <dir>] [--config <file>]";

const ISSUE_ONLY_FLAGS: &str = "--label, --manages and --connect-uri apply to token issue only";

/// JavaScript's encodeURIComponent: everything but A-Z a-z 0-9 - _ . ! ~ * ' ( ).
const URI_COMPONENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'!')
    .remove(b'~')
    .remove(b'*')
    .remove(b'\'')
    .remove(b'(')
    .remove(b')');

#[derive(Debug, Default, PartialEq)]
pub struct Arguments {
    pub port: Option<String>,
    pub data_dir: Option<String>,
    pub config: Option<String>,
    pub label: Option<String>,
    pub manages: Option<String>,
    pub connect_uri: bool,
    pub help: bool,
    pub positionals: Vec<String>,
}

/// A failure that ends the command with a status.
#[derive(Debug)]
pub struct Failure {
    pub status: i32,
    pub message: String,
}

impl Failure {
    fn new(message: impl Into<String>) -> Self {
        Self {
            status: EXIT_FAILURE,
            message: message.into(),
        }
    }
}

pub fn parse_arguments(arguments: &[String]) -> Result<Arguments, Failure> {
    let mut parsed = Arguments::default();
    let mut index = 0;
    while index < arguments.len() {
        let argument = &arguments[index];
        index += 1;
        if argument == "--" {
            parsed.positionals.extend(arguments[index..].iter().cloned());
            break;
        }
        if argument == "-h" {
            parsed.help = true;
            continue;
        }
        let Some(option) = argument.strip_prefix("--") else {
            if argument.starts_with('-') && argument.len() > 1 {
                return Err(Failure::new(format!("Unknown option '{argument}'")));
            }
            parsed.positionals.push(argument.clone());
            continue;
        };
        let (name, inline) = match option.split_once('=') {
            Some((name, value)) => (name, Some(value.to_owned())),
            None => (option, None),
        };
        if matches!(name, "connect-uri" | "help") {
            if inline.is_some() {
                return Err(Failure::new(format!("Option '--{name}' does not take an argument")));
            }
            if name == "help" {
                parsed.help = true;
            } else {
                parsed.connect_uri = true;
            }
            continue;
        }
        let slot = match name {
            "port" => &mut parsed.port,
            "data-dir" => &mut parsed.data_dir,
            "config" => &mut parsed.config,
            "label" => &mut parsed.label,
            "manages" => &mut parsed.manages,
            _ => return Err(Failure::new(format!("Unknown option '--{name}'"))),
        };
        let value = match inline {
            Some(value) => value,
            None => {
                let Some(value) = arguments.get(index) else {
                    return Err(Failure::new(format!("Option '--{name} <value>' argument missing")));
                };
                index += 1;
                value.clone()
            }
        };
        *slot = Some(value);
    }
    Ok(parsed)
}

fn config_of(arguments: &Arguments) -> Result<NodeConfig, Failure> {
    load_config(&ConfigSources {
        config_path: arguments.config.as_ref().map(PathBuf::from),
        port: arguments.port.clone(),
        data_dir: arguments.data_dir.as_ref().map(PathBuf::from),
        env_config: std::env::var_os("RECORD_CONFIG").map(PathBuf::from),
        home: std::env::var_os("HOME").map(PathBuf::from),
    })
    .map_err(|error| Failure::new(error.0))
}

/// `token issue|list|revoke`: the token or connect URI is the only line on
/// stdout, so a wrapper can render it without parsing; the rest goes to
/// stderr.
fn run_token_command(arguments: &Arguments, config: &NodeConfig) -> Result<(), Failure> {
    let store = AccessTokenStore::new(config.peer.data_dir.join("access-tokens.json"));
    let (command, rest) = match arguments.positionals.split_first() {
        Some((_, rest)) => match rest.split_first() {
            Some((command, rest)) => (command.as_str(), rest),
            None => ("", rest),
        },
        None => ("", &[][..]),
    };
    let issue_flags = arguments.label.is_some() || arguments.manages.is_some() || arguments.connect_uri;
    if command != "issue" && issue_flags {
        return Err(Failure::new(ISSUE_ONLY_FLAGS));
    }
    let failed = |error: crate::store::StoreError| Failure::new(error.to_string());
    match (command, rest.len()) {
        ("issue", _) => {
            let label = arguments
                .label
                .as_deref()
                .filter(|label| !label.is_empty() && rest.is_empty())
                .ok_or_else(|| Failure::new("token issue takes --label <label> and no other argument"))?;
            if let Some(manages) = &arguments.manages {
                record_core::access_control::parse_library_address(manages)
                    .map_err(|error| Failure::new(error.message))?;
            }
            if arguments.connect_uri && config.node_url.is_none() {
                return Err(Failure::new("--connect-uri needs node_url in the node config"));
            }
            let (token, entry) = store.issue(label).map_err(failed)?;
            eprintln!("issued {} ({}); the token is shown once", entry.id, entry.label);
            if let Some(manages) = &arguments.manages {
                let entry_json = serde_json::json!({ manages.as_str(): entry.id });
                eprintln!("add to the node config: \"managed_label_libraries\": {entry_json}");
            }
            match (&config.node_url, arguments.connect_uri) {
                (Some(node_url), true) => println!(
                    "record://connect?node_url={}&node_token={}",
                    utf8_percent_encode(node_url, URI_COMPONENT),
                    utf8_percent_encode(&token, URI_COMPONENT)
                ),
                _ => println!("{token}"),
            }
            Ok(())
        }
        ("list", 0) => {
            for entry in store.list().map_err(failed)? {
                let status = match &entry.revoked_at {
                    None => "active".to_owned(),
                    Some(at) => format!("revoked {at}"),
                };
                println!("{}\t{}\t{}\t{}", entry.id, status, entry.created_at, entry.label);
            }
            Ok(())
        }
        ("revoke", 1) => {
            let entry = store.revoke(&rest[0]).map_err(failed)?;
            eprintln!("revoked {} at {}", entry.id, entry.revoked_at.unwrap_or_default());
            Ok(())
        }
        _ => Err(Failure::new(format!(
            "unknown token command: {}",
            arguments.positionals[1..].join(" ")
        ))),
    }
}

/// Diagnostics on stderr, off unless `RUST_LOG` names what to show.
fn init_tracing() {
    if std::env::var_os("RUST_LOG").is_none() {
        return;
    }
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .try_init();
}

/// Run the command; the process exit status.
pub fn main(arguments: impl IntoIterator<Item = OsString>) -> i32 {
    let arguments: Vec<String> = arguments
        .into_iter()
        .skip(1)
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect();
    init_tracing();
    match run(&arguments) {
        Ok(()) => EXIT_OK,
        Err(failure) => {
            eprintln!("{}", failure.message);
            if failure.status != EXIT_DATA_DIR_LOCKED {
                eprintln!("{USAGE}");
            }
            failure.status
        }
    }
}

fn run(arguments: &[String]) -> Result<(), Failure> {
    let arguments = parse_arguments(arguments)?;
    if arguments.help {
        println!("{USAGE}");
        return Ok(());
    }
    let config = config_of(&arguments)?;
    if let Some(command) = arguments.positionals.first() {
        if command != "token" {
            return Err(Failure::new(format!("unknown command: {command}")));
        }
        return run_token_command(&arguments, &config);
    }
    if arguments.label.is_some() || arguments.manages.is_some() || arguments.connect_uri {
        return Err(Failure::new(ISSUE_ONLY_FLAGS));
    }
    run_node(config)
}

#[cfg(feature = "http_api")]
fn run_node(config: NodeConfig) -> Result<(), Failure> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .map_err(|error| Failure::new(error.to_string()))?;
    let result = runtime.block_on(crate::node::serve(config));
    runtime.shutdown_timeout(std::time::Duration::from_secs(1));
    result
}

#[cfg(not(feature = "http_api"))]
fn run_node(_config: NodeConfig) -> Result<(), Failure> {
    Err(Failure::new("this record-node was built without the http_api feature"))
}

#[cfg(feature = "http_api")]
pub(crate) fn locked(message: String) -> Failure {
    Failure {
        status: EXIT_DATA_DIR_LOCKED,
        message,
    }
}

#[cfg(feature = "http_api")]
pub(crate) fn failed(message: impl Into<String>) -> Failure {
    Failure::new(message)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(arguments: &[&str]) -> Result<Arguments, Failure> {
        parse_arguments(
            &arguments
                .iter()
                .map(|argument| (*argument).to_owned())
                .collect::<Vec<_>>(),
        )
    }

    #[test]
    fn options_and_positionals() {
        let parsed = parse(&["token", "issue", "--label", "x", "--connect-uri", "--data-dir=/d"]).unwrap();
        assert_eq!(parsed.positionals, vec!["token", "issue"]);
        assert_eq!(parsed.label.as_deref(), Some("x"));
        assert_eq!(parsed.data_dir.as_deref(), Some("/d"));
        assert!(parsed.connect_uri);
        assert_eq!(parse(&["--label", ""]).unwrap().label.as_deref(), Some(""));
    }

    #[test]
    fn malformed_options_fail() {
        assert!(parse(&["--nope"]).is_err());
        assert!(parse(&["--port"]).is_err());
        assert!(parse(&["--connect-uri=yes"]).is_err());
        assert!(parse(&["-x"]).is_err());
    }

    #[test]
    fn connect_uri_encodes_as_javascript_does() {
        assert_eq!(
            utf8_percent_encode("http://127.0.0.1:4100", URI_COMPONENT).to_string(),
            "http%3A%2F%2F127.0.0.1%3A4100"
        );
    }
}
