//! The resolver's offline tests, ported from record-resolver's `test/`. The
//! fake yt-dlp is a `#!/bin/sh` script each test writes, so no Node is needed.

mod destination;
mod format;
mod guarded_proxy;
mod resolve;
mod ytdlp_proxy;

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures::FutureExt;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

use super::{GuardedLookup, ResolverError};

pub fn fixture_path(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("src/resolver/testdata/yt-dlp")
        .join(format!("{name}.jsonl"))
}

pub fn load_fixture(name: &str) -> Vec<Value> {
    std::fs::read_to_string(fixture_path(name))
        .expect("fixture")
        .split('\n')
        .filter(|line| !line.is_empty())
        .map(|line| serde_json::from_str(line).expect("fixture json"))
        .collect()
}

pub async fn rejection<T: std::fmt::Debug>(
    result: impl std::future::Future<Output = Result<T, ResolverError>>,
) -> ResolverError {
    result.await.expect_err("expected a ResolverError")
}

fn quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', r"'\''"))
}

/// What the fake yt-dlp does after recording its argv.
pub enum FakeMode<'a> {
    /// Replay `testdata/yt-dlp/<name>.jsonl` on stdout.
    Fixture(&'a str),
    /// `ERROR: Unsupported URL: <url>`, exit 1.
    Unsupported,
    /// A failure with an ERROR line, exit 1.
    Fail,
    /// Never finish.
    Hang,
    /// Print a line that is not JSON.
    Garbage,
    /// Replay a fixture with every entry's `url` removed.
    StripUrl(&'a str),
}

/// A `#!/bin/sh` stand-in for yt-dlp in its own temporary directory.
pub struct FakeYtdlp {
    pub dir: tempfile::TempDir,
    pub path: PathBuf,
}

impl FakeYtdlp {
    pub fn new(mode: FakeMode<'_>) -> Self {
        Self::with_version(mode, super::YTDLP_VERSION)
    }

    pub fn with_version(mode: FakeMode<'_>, version: &str) -> Self {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("yt-dlp");
        let argv = dir.path().join("argv");
        let body = match mode {
            FakeMode::Fixture(name) => format!("cat {}", quote(&fixture_path(name).display().to_string())),
            FakeMode::Unsupported => {
                "eval \"url=\\${$#}\"\necho \"ERROR: Unsupported URL: $url\" >&2\nexit 1".to_owned()
            }
            FakeMode::Fail => {
                "printf '[youtube] x: Downloading webpage\\nERROR: [youtube] x: Video unavailable\\n' >&2\nexit 1"
                    .to_owned()
            }
            FakeMode::Hang => "exec sleep 60".to_owned(),
            FakeMode::Garbage => "echo 'this is not json'".to_owned(),
            FakeMode::StripUrl(name) => {
                let stripped = dir.path().join("stripped.jsonl");
                let lines: Vec<String> = load_fixture(name)
                    .into_iter()
                    .map(|mut entry| {
                        entry.as_object_mut().expect("object").remove("url");
                        entry.to_string()
                    })
                    .collect();
                std::fs::write(&stripped, lines.join("\n") + "\n").expect("write stripped fixture");
                format!("cat {}", quote(&stripped.display().to_string()))
            }
        };
        let script = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > {argv}\nfor arg in \"$@\"; do\n  if [ \"$arg\" = --version ]; then echo {version}; exit 0; fi\ndone\n{body}\n",
            argv = quote(&argv.display().to_string()),
            version = quote(version),
        );
        std::fs::write(&path, script).expect("write fake yt-dlp");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod fake yt-dlp");
        // A child forked by another test thread while the script was open for
        // writing holds it until that child execs; wait out ETXTBSY.
        for _ in 0..100 {
            match std::process::Command::new(&path).arg("--version").output() {
                Err(error) if error.raw_os_error() == Some(26) => std::thread::sleep(Duration::from_millis(10)),
                _ => break,
            }
        }
        Self { dir, path }
    }

    pub fn path(&self) -> String {
        self.path.display().to_string()
    }

    /// The argv of the last run.
    pub fn argv(&self) -> Vec<String> {
        std::fs::read_to_string(self.dir.path().join("argv"))
            .expect("argv")
            .lines()
            .map(str::to_owned)
            .collect()
    }
}

/// A proxy lookup that answers every name with these addresses, unchecked. It
/// stands in for a public name's resolution while connecting to a local
/// server.
pub fn answers_with(addresses: &[&str]) -> GuardedLookup {
    let addresses: Vec<IpAddr> = addresses.iter().map(|address| address.parse().expect("ip")).collect();
    Arc::new(move |_host: String| {
        let addresses = addresses.clone();
        async move { Ok(addresses) }.boxed()
    })
}

pub fn port_of(url: &str) -> u16 {
    url::Url::parse(url).expect("url").port().expect("port")
}

/// Writes `text` to the proxy and returns everything it sends back before
/// closing the connection.
pub async fn exchange(proxy_url: &str, text: &str) -> String {
    let mut socket = TcpStream::connect(("127.0.0.1", port_of(proxy_url)))
        .await
        .expect("connect");
    socket.write_all(text.as_bytes()).await.expect("write");
    let mut received = Vec::new();
    tokio::time::timeout(Duration::from_secs(15), socket.read_to_end(&mut received))
        .await
        .expect("proxy closed the connection")
        .ok();
    String::from_utf8_lossy(&received).into_owned()
}

pub fn get(target: &str) -> String {
    let host = url::Url::parse(target)
        .map(|url| match url.port() {
            Some(port) => format!("{}:{port}", url.host_str().unwrap_or_default()),
            None => url.host_str().unwrap_or_default().to_owned(),
        })
        .unwrap_or_default();
    format!("GET {target} HTTP/1.1\r\nHost: {host}\r\nProxy-Connection: keep-alive\r\nConnection: close\r\n\r\n")
}

pub fn connect_to(authority: &str) -> String {
    format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n")
}

pub fn http_response(status: &str, headers: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

type Handler = Arc<dyn Fn(&str, u16) -> String + Send + Sync>;

/// A loopback HTTP server that records `host path` for every request it gets.
/// The handler answers from the path; the default replies 200 "reached".
pub struct Origin {
    pub port: u16,
    hits: Arc<Mutex<Vec<String>>>,
    task: JoinHandle<()>,
}

impl Origin {
    pub async fn start(handler: Option<Handler>) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind origin");
        let port = listener.local_addr().expect("origin address").port();
        let hits = Arc::new(Mutex::new(Vec::new()));
        let handler =
            handler.unwrap_or_else(|| Arc::new(|_path: &str, _port: u16| http_response("200 OK", "", "reached")));
        let task = tokio::spawn({
            let hits = hits.clone();
            async move {
                while let Ok((mut socket, _)) = listener.accept().await {
                    let hits = hits.clone();
                    let handler = handler.clone();
                    tokio::spawn(async move {
                        let mut head = Vec::new();
                        let mut chunk = [0u8; 4096];
                        while !head.windows(4).any(|window| window == b"\r\n\r\n") {
                            match socket.read(&mut chunk).await {
                                Ok(0) | Err(_) => return,
                                Ok(read) => head.extend_from_slice(&chunk[..read]),
                            }
                        }
                        let text = String::from_utf8_lossy(&head).into_owned();
                        let path = text.split(' ').nth(1).unwrap_or_default().to_owned();
                        let host = text
                            .split("\r\n")
                            .find_map(|line| {
                                let (name, value) = line.split_once(':')?;
                                name.eq_ignore_ascii_case("host").then(|| value.trim().to_owned())
                            })
                            .unwrap_or_default();
                        hits.lock().unwrap().push(format!("{host} {path}"));
                        let _ = socket.write_all(handler(&path, port).as_bytes()).await;
                        let _ = socket.shutdown().await;
                    });
                }
            }
        });
        Self { port, hits, task }
    }

    pub fn hits(&self) -> Vec<String> {
        self.hits.lock().unwrap().clone()
    }
}

impl Drop for Origin {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Whether the proxy still answers on its port: a CONNECT to a loopback
/// literal through it adds a refusal only while it is listening. A plain
/// "connection refused" probe races with another test taking the freed port.
pub async fn still_listening(proxy: &super::GuardedProxy) -> bool {
    let before = proxy.refusals().len();
    let Ok(mut socket) = TcpStream::connect(("127.0.0.1", port_of(proxy.url()))).await else {
        return false;
    };
    let _ = socket.write_all(connect_to("127.0.0.1:1").as_bytes()).await;
    let mut received = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), socket.read_to_end(&mut received)).await;
    proxy.refusals().len() > before
}
