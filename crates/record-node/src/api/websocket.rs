//! The event bridge at `/api/ws` (7-http-api.yaml, x-websocket-events): the
//! client offers the `record` subprotocol and, with a token,
//! `bearer.<token>`; the node selects `record`, so the token is never
//! echoed. On a listener that requires a token, an upgrade without a valid
//! one is refused with 401, and a token revoked while its socket is open
//! closes the socket with 1008. Each socket receives every event the peer
//! emits as one JSON text frame.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use tokio::sync::{broadcast, mpsc};

use super::{origin_allowed, App, Listener};

pub const SUBPROTOCOL: &str = "record";
const TOKEN_PREFIX: &str = "bearer.";
pub const CLOSE_TOKEN_REVOKED: u16 = 1008;
pub const CLOSE_GOING_AWAY: u16 = 1001;

struct Client {
    token: Option<String>,
    requires_token: bool,
    control: mpsc::UnboundedSender<(u16, &'static str)>,
}

#[derive(Default)]
pub struct Clients {
    next: AtomicU64,
    clients: Mutex<HashMap<u64, Client>>,
}

impl Clients {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<u64, Client>> {
        self.clients.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Close every socket whose token no longer authenticates.
    pub fn revalidate(&self, tokens: &super::tokens::Tokens) {
        for client in self.lock().values() {
            if client.requires_token && matches!(tokens.authenticate(client.token.as_deref()), Ok(false)) {
                let _ = client.control.send((CLOSE_TOKEN_REVOKED, "token revoked"));
            }
        }
    }

    pub fn close_all(&self) {
        for client in self.lock().values() {
            let _ = client.control.send((CLOSE_GOING_AWAY, "server shutting down"));
        }
    }

    pub fn is_empty(&self) -> bool {
        self.lock().is_empty()
    }
}

fn refuse(status: StatusCode) -> Response {
    (status, [(header::CONNECTION, "close")]).into_response()
}

fn offered_subprotocols(parts: &Parts) -> Vec<String> {
    parts
        .headers
        .get_all(header::SEC_WEBSOCKET_PROTOCOL)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(|protocol| protocol.trim().to_owned())
        .filter(|protocol| !protocol.is_empty())
        .collect()
}

pub async fn upgrade(app: Arc<App>, listener: Listener, mut parts: Parts) -> Response {
    let origin = parts.headers.get(header::ORIGIN).and_then(|value| value.to_str().ok());
    if !origin_allowed(&app.cors_origins, origin) {
        return refuse(StatusCode::FORBIDDEN);
    }
    let offered = offered_subprotocols(&parts);
    if !offered.is_empty() && !offered.iter().any(|protocol| protocol == SUBPROTOCOL) {
        return refuse(StatusCode::BAD_REQUEST);
    }
    let token = offered
        .iter()
        .find_map(|protocol| protocol.strip_prefix(TOKEN_PREFIX))
        .map(str::to_owned);
    if listener.requires_token {
        match app.tokens.authenticate(token.as_deref()) {
            Ok(true) => {}
            Ok(false) => return refuse(StatusCode::UNAUTHORIZED),
            Err(error) => {
                return refuse(StatusCode::from_u16(error.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR))
            }
        }
    }
    let upgrade = match WebSocketUpgrade::from_request_parts(&mut parts, &()).await {
        Ok(upgrade) => upgrade,
        Err(rejection) => return rejection.into_response(),
    };
    upgrade
        .protocols([SUBPROTOCOL])
        .on_upgrade(move |socket| run(app, listener, token, socket))
}

async fn run(app: Arc<App>, listener: Listener, token: Option<String>, mut socket: WebSocket) {
    let (control, mut controls) = mpsc::unbounded_channel();
    let id = app.clients.next.fetch_add(1, Ordering::Relaxed);
    app.clients.lock().insert(
        id,
        Client {
            token: token.clone(),
            requires_token: listener.requires_token,
            control,
        },
    );
    // A revocation that landed between the check and the upgrade.
    if listener.requires_token && matches!(app.tokens.authenticate(token.as_deref()), Ok(false)) {
        let _ = app.clients.lock()[&id]
            .control
            .send((CLOSE_TOKEN_REVOKED, "token revoked"));
    }
    let mut events = app.peer.subscribe();
    loop {
        tokio::select! {
            closing = controls.recv() => {
                let (code, reason) = closing.unwrap_or((CLOSE_GOING_AWAY, "server shutting down"));
                let _ = socket
                    .send(Message::Close(Some(CloseFrame { code, reason: reason.into() })))
                    .await;
                break;
            }
            event = events.recv() => match event {
                Ok(event) => {
                    if socket.send(Message::Text(event.to_string().into())).await.is_err() {
                        break;
                    }
                }
                Err(broadcast::error::RecvError::Lagged(_)) => {}
                Err(broadcast::error::RecvError::Closed) => break,
            },
            received = socket.recv() => match received {
                Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                Some(Ok(_)) => {}
            },
        }
    }
    app.clients.lock().remove(&id);
}
