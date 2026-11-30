//! The chapter 7 routes: each checks its request against 7-http-api.yaml as
//! the reference node's validator does, calls the peer, and answers with the
//! API shape or an error envelope.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{header, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::{json, Value};

use super::error::{json_response, ApiError, ApiResult};
use super::request::{is_track_id, js_length, ApiRequest, Fields};
use super::sniff::{sniff_audio, sniff_image, SNIFF_BYTES};
use super::App;
use crate::index::reads::TRACK_SORTS;
use crate::peer::{LabelChange, PeerError, TrackQuery};

const IMAGE_MAX_BYTES: usize = 16 * 1024 * 1024;
const IMMUTABLE: &str = "private, max-age=31536000, immutable";
const LISTEN_FUTURE_SKEW_MS: u64 = 5 * 60 * 1000;
const LISTEN_PAST_WINDOW_MS: u64 = 90 * 24 * 60 * 60 * 1000;

fn ok(value: Value) -> ApiResult {
    Ok(json_response(StatusCode::OK, &value))
}

fn status(code: StatusCode, value: Value) -> ApiResult {
    Ok(json_response(code, &value))
}

fn empty(code: StatusCode) -> ApiResult {
    Ok(code.into_response())
}

fn found(value: Option<Value>, message: impl FnOnce() -> String) -> ApiResult {
    match value {
        Some(value) => ok(value),
        None => Err(ApiError::not_found(message())),
    }
}

fn path_track_id(id: &str) -> Result<(), ApiError> {
    if is_track_id(id) {
        Ok(())
    } else {
        Err(ApiError::validation(
            "/params/id",
            "must match pattern \"^[a-f0-9]{64}$\"",
        ))
    }
}

/// A label write to a node-managed label library needs that library's token.
fn assert_label_writer(app: &App, request: &ApiRequest, library_address: Option<&str>) -> Result<(), ApiError> {
    let Some(address) = library_address else {
        return Ok(());
    };
    match app.managed_label_libraries.get(address) {
        Some(token_id) if request.token_id.as_deref() != Some(token_id.as_str()) => Err(ApiError::new(
            403,
            "FORBIDDEN",
            format!("the node manages the labels of {address}; only its access token may write them"),
        )),
        _ => Ok(()),
    }
}

/// A uri-format string (RFC 3986 with a scheme), as the validator checks it.
fn assert_uri(field: &str, value: &str) -> Result<(), ApiError> {
    url::Url::parse(value)
        .map(|_| ())
        .map_err(|_| ApiError::validation(field, "must match format \"uri\""))
}

pub async fn route(app: &Arc<App>, request: ApiRequest) -> ApiResult {
    let segments: Vec<&str> = request.segments.iter().map(String::as_str).collect();
    let method = request.method.clone();
    let get = method == Method::GET || method == Method::HEAD;
    match segments.as_slice() {
        ["settings"] if get => ok(app.peer.settings()),
        ["peers"] if get => ok(app.peer.peers()),
        ["network-census"] if get => network_census(app, &request).await,
        ["identity"] if get => ok(app.peer.identity()?),
        ["identity", "export"] if get => ok(app.peer.export_identity()?),
        ["identity", "import"] if method == Method::POST => {
            let body = request.json_optional()?;
            let private_key = Fields(&body).string("private_key")?;
            ok(app.peer.import_identity(private_key.as_deref())?)
        }
        ["identity", "profile"] if get => ok(app.peer.profile()?),
        ["identity", "profile"] if method == Method::PUT => {
            let body = request.json()?;
            let fields = Fields(&body);
            let name = fields.bounded_string("name", 1, 128)?;
            let bio = fields.bounded_string("bio", 0, 1024)?;
            let avatar = fields.string("avatar")?;
            if let Some(avatar) = &avatar {
                if record_core::content_id::canonical_cid(avatar).is_err() {
                    return Err(ApiError::validation("avatar", "not a CID")
                        .with_message("avatar must be a content-addressed CID, not a URL"));
                }
            }
            ok(app.peer.set_profile(name, bio, avatar)?)
        }
        ["identity", "libraries"] if get => ok(app.peer.own_libraries()?),
        ["identity", "libraries"] if method == Method::POST => {
            let body = request.json()?;
            let name = Fields(&body)
                .bounded_string("name", 1, 128)?
                .ok_or_else(|| ApiError::validation("/body/name", "must have required property 'name'"))?;
            status(StatusCode::CREATED, app.peer.create_own_library(&name)?)
        }
        ["identity", "libraries", address] if method == Method::DELETE => {
            app.peer.retire_own_library(address)?;
            empty(StatusCode::NO_CONTENT)
        }
        ["identity", "capabilities"] if get => ok(app.peer.held_capabilities()?),
        ["identity", "meta-log"] if get => {
            let (offset, limit) = request.page()?;
            let record_type = match request.query_one("type") {
                None => None,
                Some(record_type) if ["library", "link", "pin", "profile"].contains(&record_type) => Some(record_type),
                Some(_) => {
                    return Err(ApiError::validation(
                        "/query/type",
                        "must be equal to one of the allowed values",
                    ))
                }
            };
            let current_only = request.query_boolean("current_only")?;
            ok(app
                .peer
                .meta_log(offset as usize, limit as usize, record_type, current_only)?)
        }
        ["libraries"] if get => ok(app.peer.list_libraries()?),
        ["libraries"] if method == Method::POST => {
            let body = request.json()?;
            let fields = Fields(&body);
            let address = fields.required_string("library_address")?;
            let alias = match body.get("alias") {
                None | Some(Value::Null) => None,
                Some(Value::String(alias)) if js_length(alias) <= 128 => Some(alias.clone()),
                Some(_) => {
                    return Err(ApiError::validation(
                        "/body/alias",
                        "must be a string of at most 128 characters or null",
                    ))
                }
            };
            ok(app.peer.link_library(&address, alias)?)
        }
        ["libraries", address] if get => {
            found(app.peer.get_library(address)?, || format!("unknown library: {address}"))
        }
        ["libraries", address] if method == Method::DELETE => {
            known_library(app, address)?;
            app.peer.unlink_library(address)?;
            empty(StatusCode::NO_CONTENT)
        }
        ["libraries", address, "replication-policy"] if get => ok(app.peer.replication_policy(address)?),
        ["libraries", address, "replication-policy"] if method == Method::PUT => {
            let body = request.json()?;
            let fields = Fields(&body);
            let mode = fields.required_string("mode")?;
            if !["full", "selective", "index_only"].contains(&mode.as_str()) {
                return Err(ApiError::validation(
                    "/body/mode",
                    "must be equal to one of the allowed values",
                ));
            }
            let filter = fields.typed_object("filter")?.cloned().map(Value::Object);
            ok(app.peer.set_replication_policy(address, &mode, filter.as_ref())?)
        }
        ["libraries", address, "capabilities"] if get => {
            known_library(app, address)?;
            ok(app.peer.list_capabilities(address)?)
        }
        ["libraries", address, "capabilities"] if method == Method::POST => {
            known_library(app, address)?;
            issue_capability(app, address, &request)
        }
        ["libraries", address, "capabilities", id] if method == Method::DELETE => {
            known_library(app, address)?;
            app.peer
                .revoke_capability(address, id, request.query_one("capability_id"))?;
            empty(StatusCode::NO_CONTENT)
        }
        ["libraries", address, "connect"] if method == Method::POST => {
            known_library(app, address)?;
            app.peer.connect_library(address)?;
            empty(StatusCode::ACCEPTED)
        }
        ["libraries", address, "disconnect"] if method == Method::POST => {
            known_library(app, address)?;
            app.peer.disconnect_library(address)?;
            empty(StatusCode::ACCEPTED)
        }
        ["libraries", address, "about"] if get => {
            found(app.peer.about(address)?, || format!("unknown library: {address}"))
        }
        ["libraries", address, "about"] if method == Method::POST => {
            let body = request.json()?;
            let fields = Fields(&body);
            let name = fields
                .bounded_string("name", 1, 128)?
                .ok_or_else(|| ApiError::validation("/body/name", "must have required property 'name'"))?;
            let capability_id = fields.string("capability_id")?;
            known_library(app, address)?;
            ok(app.peer.set_about(address, &name, capability_id.as_deref())?)
        }
        ["libraries", address, "labels"] if get => {
            let (offset, limit) = request.page()?;
            ok(app.peer.library_labels(address, offset, limit)?)
        }
        ["libraries", address, "profile"] if get => found(app.peer.library_profile(address)?, || {
            format!("no owner profile known for {address}")
        }),
        ["listens"] if get => {
            let (offset, limit) = request.page()?;
            ok(app.peer.list_listens(offset, limit)?)
        }
        ["listens"] if method == Method::POST => post_listen(app, &request),
        ["tracks"] if get => list_tracks(app, &request),
        ["tracks"] if method == Method::POST => {
            let body = request.json()?;
            let fields = Fields(&body);
            let content_cid = fields.required_string("content_cid")?;
            let tags = fields.labels("tags")?;
            let library_address = fields.string("library_address")?;
            let capability_id = fields.string("capability_id")?;
            if tags.is_some() {
                assert_label_writer(app, &request, library_address.as_deref())?;
            }
            ok(app.peer.add_track(
                &content_cid,
                tags.as_deref(),
                library_address.as_deref(),
                capability_id.as_deref(),
            )?)
        }
        ["tracks", id] if method == Method::PATCH => {
            path_track_id(id)?;
            let body = request.json()?;
            let fields = Fields(&body);
            let tags = fields
                .object("tags")?
                .ok_or_else(|| ApiError::validation("/body/tags", "must have required property 'tags'"))?;
            if tags.is_empty() {
                return Err(ApiError::validation(
                    "/body/tags",
                    "must NOT have fewer than 1 properties",
                ));
            }
            let library_address = fields.string("library_address")?;
            let capability_id = fields.string("capability_id")?;
            ok(app
                .peer
                .update_track(id, tags, library_address.as_deref(), capability_id.as_deref())?)
        }
        ["tracks", id] if method == Method::DELETE => {
            path_track_id(id)?;
            app.peer.remove_track(id, request.query_one("library_address"))?;
            empty(StatusCode::NO_CONTENT)
        }
        ["tracks", id, "rederive"] if method == Method::POST => {
            path_track_id(id)?;
            let body = request.json_optional()?;
            let fields = Fields(&body);
            let library_address = fields.string("library_address")?;
            let capability_id = fields.string("capability_id")?;
            rederive(app, id, library_address, capability_id).await
        }
        ["tracks", id, "tags"] if method == Method::PATCH => {
            path_track_id(id)?;
            let body = request.json()?;
            let fields = Fields(&body);
            let change = LabelChange {
                add: fields.labels("add")?,
                remove: fields.labels("remove")?,
                set: fields.labels("set")?,
            };
            let library_address = fields.string("library_address")?;
            let capability_id = fields.string("capability_id")?;
            assert_label_writer(app, &request, library_address.as_deref())?;
            ok(app
                .peer
                .change_labels(id, &change, library_address.as_deref(), capability_id.as_deref())?)
        }
        ["tracks", cid, "pin"] if method == Method::POST => {
            app.peer.pin_track(cid)?;
            empty(StatusCode::NO_CONTENT)
        }
        ["tracks", cid, "pin"] if method == Method::DELETE => {
            app.peer.unpin_track(cid)?;
            empty(StatusCode::NO_CONTENT)
        }
        ["tags"] if get => {
            let prefix = request.query_one("prefix");
            if prefix.is_some_and(|prefix| !(1..=128).contains(&js_length(prefix))) {
                return Err(ApiError::validation("/query/prefix", "must be 1 to 128 characters"));
            }
            let scope = request.query_all("library_addresses");
            let labels = request.query_all("label_libraries");
            let managed: Vec<String> = app.managed_label_libraries.keys().cloned().collect();
            ok(app
                .peer
                .list_tags(scope.as_deref(), labels.as_deref(), prefix, &managed)?)
        }
        ["tags"] if method == Method::POST => {
            let body = request.json()?;
            let fields = Fields(&body);
            let track_id = fields.track_id("track_id")?;
            let tag = fields
                .labels_single("tag")?
                .ok_or_else(|| ApiError::validation("/body/tag", "must have required property 'tag'"))?;
            let library_address = fields.string("library_address")?;
            let capability_id = fields.string("capability_id")?;
            assert_label_writer(app, &request, library_address.as_deref())?;
            let change = LabelChange {
                add: Some(vec![tag]),
                ..LabelChange::default()
            };
            ok(app
                .peer
                .change_labels(&track_id, &change, library_address.as_deref(), capability_id.as_deref())?)
        }
        ["tags"] if method == Method::DELETE => {
            let track_id = request
                .query_one("track_id")
                .ok_or_else(|| ApiError::validation("/query/track_id", "must have required property 'track_id'"))?;
            if !is_track_id(track_id) {
                return Err(ApiError::validation(
                    "/query/track_id",
                    "must match pattern \"^[a-f0-9]{64}$\"",
                ));
            }
            let tag = request
                .query_one("tag")
                .ok_or_else(|| ApiError::validation("/query/tag", "must have required property 'tag'"))?;
            let library_address = request.query_one("library_address");
            assert_label_writer(app, &request, library_address)?;
            let change = LabelChange {
                remove: Some(vec![tag.to_owned()]),
                ..LabelChange::default()
            };
            ok(app
                .peer
                .change_labels(track_id, &change, library_address, request.query_one("capability_id"))?)
        }
        ["tags", "batch"] if method == Method::POST => label_batch(app, &request),
        ["import", "url"] if method == Method::POST => import_url(app, &request).await,
        ["audio", cid] if method == Method::HEAD => empty(if app.peer.has_audio(cid) {
            StatusCode::OK
        } else {
            StatusCode::NOT_FOUND
        }),
        ["audio", cid] if method == Method::GET => {
            audio_from_peers(app, &request, cid).await;
            audio(app, &request, cid)
        }
        ["images"] if method == Method::POST => post_image(app, &request).await,
        ["images", cid] if method == Method::HEAD => {
            let local = app
                .peer
                .read_file(cid, IMAGE_MAX_BYTES)
                .is_some_and(|bytes| sniff_image(&bytes[..bytes.len().min(SNIFF_BYTES)]).is_some());
            empty(if local { StatusCode::OK } else { StatusCode::NOT_FOUND })
        }
        ["images", cid] if method == Method::GET => {
            image_from_peers(app, cid).await;
            image(app, cid)
        }
        ["resolve"] if get => resolve(app, &request).await,
        _ => Err(not_routed(&segments)),
    }
}

/// An unknown path is 404; a known path with another method is 405.
fn not_routed(segments: &[&str]) -> ApiError {
    let known = matches!(
        segments,
        ["settings"
            | "peers"
            | "network-census"
            | "identity"
            | "libraries"
            | "listens"
            | "tracks"
            | "tags"
            | "images"
            | "resolve"]
            | [
                "identity",
                "export" | "import" | "profile" | "libraries" | "capabilities" | "meta-log"
            ]
            | ["identity", "libraries", _]
            | ["libraries", _]
            | [
                "libraries",
                _,
                "replication-policy" | "capabilities" | "connect" | "disconnect" | "about" | "labels" | "profile"
            ]
            | ["libraries", _, "capabilities", _]
            | ["tracks", _]
            | ["tracks", _, "rederive" | "tags" | "pin"]
            | ["tags", "batch"]
            | ["import", "file" | "url"]
            | ["audio", _]
            | ["images", _]
    );
    if known {
        ApiError::new(405, "NOT_FOUND", "method not allowed")
    } else {
        ApiError::not_found(format!("not found: /api/{}", segments.join("/")))
    }
}

fn known_library(app: &App, address: &str) -> Result<(), ApiError> {
    match app.peer.get_library(address)? {
        Some(_) => Ok(()),
        None => Err(ApiError::not_found(format!("unknown library: {address}"))),
    }
}

impl ApiError {
    fn with_message(mut self, message: &str) -> Self {
        self.message = message.to_owned();
        self
    }
}

impl Fields<'_> {
    /// One label field: a string of 1 to 128 characters.
    fn labels_single(&self, name: &str) -> Result<Option<String>, ApiError> {
        self.bounded_string(name, 1, 128)
    }
}

async fn network_census(app: &App, request: &ApiRequest) -> ApiResult {
    let date = request.query_one("date");
    let is_date = |text: &str| {
        text.len() == 10
            && text.bytes().enumerate().all(|(index, byte)| match index {
                4 | 7 => byte == b'-',
                _ => byte.is_ascii_digit(),
            })
    };
    if date.is_some_and(|date| !is_date(date)) {
        return Err(ApiError::new(400, "VALIDATION_ERROR", "date must be YYYY-MM-DD"));
    }
    let row = match &app.census {
        Some(census) => census.read_row(date).await,
        None => None,
    };
    found(row, || format!("no census row for {}", date.unwrap_or("today")))
}

fn issue_capability(app: &App, address: &str, request: &ApiRequest) -> ApiResult {
    let body = request.json()?;
    let fields = Fields(&body);
    let grantee = fields
        .typed_object("grantee")?
        .ok_or_else(|| ApiError::validation("/body/grantee", "must have required property 'grantee'"))?;
    let actions = match body.get("actions") {
        Some(Value::Array(actions)) if (1..=16).contains(&actions.len()) => actions
            .iter()
            .map(|action| action.as_str().map(str::to_owned))
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| ApiError::validation("/body/actions", "items must be string"))?,
        _ => {
            return Err(ApiError::validation(
                "/body/actions",
                "must be an array of 1 to 16 action strings",
            ))
        }
    };
    let filter = fields.typed_object("filter")?.cloned().map(Value::Object);
    let conditions = match body.get("conditions") {
        None => Vec::new(),
        Some(Value::Array(conditions))
            if conditions
                .iter()
                .all(|condition| condition.get("type").is_some_and(Value::is_string)) =>
        {
            conditions.clone()
        }
        Some(_) => {
            return Err(ApiError::validation(
                "/body/conditions",
                "must be an array of ConditionSpec objects",
            ))
        }
    };
    let capability_id = fields.string("capability_id")?;
    status(
        StatusCode::CREATED,
        app.peer.issue_capability(
            address,
            &Value::Object(grantee.clone()),
            &actions,
            filter.as_ref(),
            &conditions,
            capability_id.as_deref(),
        )?,
    )
}

fn post_listen(app: &App, request: &ApiRequest) -> ApiResult {
    let body = request.json()?;
    let fields = Fields(&body);
    let track_id = fields.required_string("track_id")?;
    let library_address = fields.required_string("library_address")?;
    let listened_at_ms = match body.get("listened_at_ms") {
        None => None,
        Some(value) => match value.as_u64() {
            Some(ms) => Some(ms),
            None => {
                return Err(ApiError::validation(
                    "/body/listened_at_ms",
                    "must be an integer of at least 0",
                ))
            }
        },
    };
    let client_listen_id = fields.string("client_listen_id")?;
    if let Some(id) = &client_listen_id {
        let valid = (1..=128).contains(&id.len())
            && id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'-'));
        if !valid {
            return Err(ApiError::validation(
                "/body/client_listen_id",
                "must match pattern \"^[A-Za-z0-9._:-]{1,128}$\"",
            ));
        }
        if listened_at_ms.is_none() {
            return Err(ApiError::validation(
                "/body",
                "must have property listened_at_ms when property client_listen_id is present",
            ));
        }
    }
    if let Some(at) = listened_at_ms {
        let now = crate::peer::now_ms();
        if at > now + LISTEN_FUTURE_SKEW_MS || at < now.saturating_sub(LISTEN_PAST_WINDOW_MS) {
            return Err(ApiError::validation(
                "listened_at_ms",
                "more than 5 minutes ahead of the node or more than 90 days behind it",
            )
            .with_message("listened_at_ms is outside the window this node accepts"));
        }
    }
    ok(app
        .peer
        .record_listen(&track_id, &library_address, listened_at_ms, client_listen_id.as_deref())?)
}

fn list_tracks(app: &App, request: &ApiRequest) -> ApiResult {
    let (offset, limit) = request.page()?;
    let sort = request.query_enum("sort", &TRACK_SORTS, "added_at")?;
    let order = request.query_enum("order", &["asc", "desc"], "desc")?;
    let shuffle = request.query_boolean("shuffle")?;
    let tag_groups = match request.query_one("tag_groups") {
        None => Vec::new(),
        Some(text) => {
            let groups: Option<Vec<Vec<String>>> = serde_json::from_str(text).ok();
            match groups {
                Some(groups)
                    if (1..=32).contains(&groups.len())
                        && groups.iter().all(|group| {
                            (1..=256).contains(&group.len())
                                && group.iter().all(|label| (1..=128).contains(&js_length(label)))
                        }) =>
                {
                    groups
                }
                _ => {
                    return Err(ApiError::validation(
                        "/query/tag_groups",
                        "must be a JSON array of 1 to 32 arrays of 1 to 256 labels",
                    ))
                }
            }
        }
    };
    let query = TrackQuery {
        library_addresses: request.query_all("library_addresses"),
        label_libraries: request.query_all("label_libraries"),
        tags: request.query_all("tags").unwrap_or_default(),
        tag_groups,
        query: request.query_one("query").map(str::to_owned),
        shuffle,
        sort,
        descending: order == "desc",
        offset,
        limit,
    };
    ok(app.peer.list_tracks(&query)?)
}

fn label_batch(app: &App, request: &ApiRequest) -> ApiResult {
    let body = request.json()?;
    let fields = Fields(&body);
    let items = match body.get("items") {
        Some(Value::Array(items)) if (1..=200).contains(&items.len()) => items,
        Some(Value::Array(_)) => {
            return Err(ApiError::validation("/body/items", "must hold 1 to 200 items"));
        }
        _ => {
            return Err(ApiError::validation(
                "/body/items",
                "must have required property 'items'",
            ))
        }
    };
    let mut changes = Vec::with_capacity(items.len());
    for item in items {
        let Value::Object(item) = item else {
            return Err(ApiError::validation("/body/items", "items must be objects"));
        };
        let item_fields = Fields(item);
        changes.push((
            item_fields.track_id("track_id")?,
            LabelChange {
                add: item_fields.labels("add")?,
                remove: item_fields.labels("remove")?,
                set: item_fields.labels("set")?,
            },
        ));
    }
    let library_address = fields.string("library_address")?;
    let capability_id = fields.string("capability_id")?;
    assert_label_writer(app, request, library_address.as_deref())?;
    ok(app
        .peer
        .change_labels_batch(&changes, library_address.as_deref(), capability_id.as_deref())?)
}

/// The parts of a multipart/form-data body: each field's name, file name
/// and bytes.
async fn multipart_parts(request: &ApiRequest) -> Result<Vec<(String, Option<String>, Vec<u8>)>, ApiError> {
    let content_type = request
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    let boundary = multer::parse_boundary(content_type)
        .map_err(|_| ApiError::validation("/body", "must be multipart/form-data"))?;
    let body = request.body.clone();
    let stream = futures::stream::once(async move { Ok::<_, std::io::Error>(body) });
    let mut multipart = multer::Multipart::new(stream, boundary);
    let mut parts = Vec::new();
    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|error| ApiError::validation("/body", error.to_string()))?
    {
        let name = field.name().unwrap_or_default().to_owned();
        let file_name = field.file_name().map(str::to_owned);
        let bytes = field
            .bytes()
            .await
            .map_err(|error| ApiError::validation("/body", error.to_string()))?;
        parts.push((name, file_name, bytes.to_vec()));
    }
    Ok(parts)
}

async fn post_image(app: &App, request: &ApiRequest) -> ApiResult {
    let parts = multipart_parts(request).await?;
    let Some((_, _, bytes)) = parts
        .into_iter()
        .find(|(name, file_name, _)| name == "file" && file_name.is_some())
    else {
        return Err(ApiError::validation("/body/file", "must have required property 'file'"));
    };
    if bytes.len() > IMAGE_MAX_BYTES {
        return Err(ApiError::new(413, "VALIDATION_ERROR", "the file is over 16 MiB"));
    }
    let Some(mime) = sniff_image(&bytes[..bytes.len().min(SNIFF_BYTES)]) else {
        return Err(ApiError::validation("file", "does not sniff as image/*").with_message("file is not an image"));
    };
    let cid = app.peer.put_image(&bytes)?;
    status(StatusCode::CREATED, json!({ "cid": cid, "mime": mime }))
}

/// A blob not stored is fetched from peers before it is read: the blocks
/// a range and the sniff need, within one request's wait budget, into the
/// node's bounded cache, never pinned (§4.6.1, chapter 8 §8.6.5a).
async fn audio_from_peers(app: &App, request: &ApiRequest, cid: &str) {
    let Some(replication) = app.peer.replication() else {
        return;
    };
    if app.peer.has_audio(cid) {
        return;
    }
    let range_header = request
        .headers
        .get(header::RANGE)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    replication
        .on_demand()
        .fetch(&app.peer, cid, |size| {
            let (start, end) = match byte_range(range_header.as_deref(), size) {
                Ok(Some(range)) => range,
                Ok(None) => (0, size.saturating_sub(1)),
                Err(()) => return Vec::new(),
            };
            vec![0..size.min(SNIFF_BYTES as u64), start..end + 1]
        })
        .await;
}

async fn image_from_peers(app: &App, cid: &str) {
    let Some(replication) = app.peer.replication() else {
        return;
    };
    if app.peer.has_audio(cid) {
        return;
    }
    replication
        .on_demand()
        .fetch(&app.peer, cid, |size| {
            let whole = 0..size;
            if size > IMAGE_MAX_BYTES as u64 {
                Vec::new()
            } else {
                vec![whole]
            }
        })
        .await;
}

fn image(app: &App, cid: &str) -> ApiResult {
    let image = app.peer.read_file(cid, IMAGE_MAX_BYTES).and_then(|bytes| {
        let mime = sniff_image(&bytes[..bytes.len().min(SNIFF_BYTES)])?;
        Some((bytes, mime))
    });
    let Some((bytes, mime)) = image else {
        return Err(ApiError::not_found(format!("no image locally or from peers: {cid}")));
    };
    let mut response = Response::new(Body::from(bytes));
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(mime));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static(IMMUTABLE));
    Ok(response)
}

/// A single byte range of a `Range` header against a blob of `size` bytes:
/// `Ok(None)` for no usable range, `Err(())` when none lies within the blob.
fn byte_range(header: Option<&str>, size: u64) -> Result<Option<(u64, u64)>, ()> {
    let Some(spec) = header.and_then(|header| header.trim().strip_prefix("bytes=")) else {
        return Ok(None);
    };
    let mut ranges = Vec::new();
    for part in spec.split(',') {
        let Some((start, end)) = part.trim().split_once('-') else {
            return Ok(None);
        };
        let (start, end) = match (start.trim(), end.trim()) {
            ("", suffix) => {
                let Ok(suffix) = suffix.parse::<u64>() else {
                    return Ok(None);
                };
                (size.saturating_sub(suffix), size.saturating_sub(1))
            }
            (start, "") => {
                let Ok(start) = start.parse::<u64>() else {
                    return Ok(None);
                };
                (start, size.saturating_sub(1))
            }
            (start, end) => {
                let (Ok(start), Ok(end)) = (start.parse::<u64>(), end.parse::<u64>()) else {
                    return Ok(None);
                };
                (start, end.min(size.saturating_sub(1)))
            }
        };
        if start <= end && start < size {
            ranges.push((start, end));
        }
    }
    if ranges.is_empty() {
        return Err(());
    }
    ranges.sort_unstable();
    let mut combined: Vec<(u64, u64)> = Vec::new();
    for (start, end) in ranges {
        match combined.last_mut() {
            Some(last) if start <= last.1 + 1 => last.1 = last.1.max(end),
            _ => combined.push((start, end)),
        }
    }
    Ok((combined.len() == 1).then(|| combined[0]))
}

fn audio(app: &Arc<App>, request: &ApiRequest, cid: &str) -> ApiResult {
    let not_found = || ApiError::not_found(format!("not available locally or from peers: {cid}"));
    let Some(size) = app.peer.blob_size(cid) else {
        return Err(not_found());
    };
    let range_header = request.headers.get(header::RANGE).and_then(|value| value.to_str().ok());
    let range = match byte_range(range_header, size) {
        Ok(range) => range,
        Err(()) => {
            let mut response = StatusCode::RANGE_NOT_SATISFIABLE.into_response();
            let headers = response.headers_mut();
            headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
            if let Ok(value) = HeaderValue::from_str(&format!("bytes */{size}")) {
                headers.insert(header::CONTENT_RANGE, value);
            }
            return Ok(response);
        }
    };
    let head = app
        .peer
        .read_range(cid, 0..size.min(SNIFF_BYTES as u64))
        .ok_or_else(not_found)?;
    let mime = sniff_audio(&head).unwrap_or("application/octet-stream");
    let (start, end) = range.unwrap_or((0, size.saturating_sub(1)));
    let body = if size == 0 {
        Body::empty()
    } else {
        super::audio::range_body(&app.peer, cid, start, end + 1).ok_or_else(not_found)?
    };
    let mut response = Response::new(body);
    *response.status_mut() = if range.is_some() {
        StatusCode::PARTIAL_CONTENT
    } else {
        StatusCode::OK
    };
    let length = if size == 0 { 0 } else { end - start + 1 };
    let headers = response.headers_mut();
    headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(mime));
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(length));
    if range.is_some() {
        if let Ok(value) = HeaderValue::from_str(&format!("bytes {start}-{end}/{size}")) {
            headers.insert(header::CONTENT_RANGE, value);
        }
    }
    Ok(response)
}

/// A file part's extension as uploaded, kept so the ingest tools can tell
/// the container; only a short alphanumeric one is kept.
fn upload_extension(file_name: &str) -> String {
    std::path::Path::new(file_name)
        .extension()
        .and_then(|extension| extension.to_str())
        .filter(|extension| {
            !extension.is_empty() && extension.len() <= 16 && extension.chars().all(|c| c.is_ascii_alphanumeric())
        })
        .map(|extension| format!(".{extension}"))
        .unwrap_or_default()
}

/// `POST /import/file`: each `files` part is written to its own temporary
/// file as it arrives, with no size limit and nothing held in memory, then
/// the target is checked and the files handed to ingest, which owns them
/// from then on. Until then they are this request's to remove.
#[cfg(feature = "ingest")]
pub async fn import_files(app: &Arc<App>, headers: &axum::http::HeaderMap, body: Body) -> ApiResult {
    let mut uploads: Vec<crate::ingest::Upload> = Vec::new();
    let result = buffer_uploads(headers, body, &mut uploads).await;
    let accepted = result.and_then(|(fields, count)| {
        if count == 0 {
            return Err(ApiError::validation(
                "/body/files",
                "must have required property 'files'",
            ));
        }
        let field = |name: &str| fields.get(name).filter(|value| !value.is_empty()).cloned();
        let target = crate::ingest::Target {
            library_address: field("library_address"),
            capability_id: field("capability_id"),
        };
        let import_id = app.ingest.import_files(std::mem::take(&mut uploads), target)?;
        Ok((import_id, count))
    });
    match accepted {
        Ok((import_id, count)) => status(
            StatusCode::ACCEPTED,
            json!({ "import_id": import_id, "file_count": count }),
        ),
        Err(error) => {
            for upload in &uploads {
                let _ = tokio::fs::remove_file(&upload.path).await;
            }
            Err(error)
        }
    }
}

#[cfg(feature = "ingest")]
async fn buffer_uploads(
    headers: &axum::http::HeaderMap,
    body: Body,
    uploads: &mut Vec<crate::ingest::Upload>,
) -> Result<(std::collections::BTreeMap<String, String>, usize), ApiError> {
    use tokio::io::AsyncWriteExt;
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    let boundary = multer::parse_boundary(content_type)
        .map_err(|_| ApiError::validation("/body", "must be multipart/form-data"))?;
    let mut multipart = multer::Multipart::new(body.into_data_stream(), boundary);
    let invalid = |error: multer::Error| ApiError::validation("/body", error.to_string());
    let io = |error: std::io::Error| ApiError::from(crate::peer::PeerError::Internal(error.to_string()));
    let mut fields = std::collections::BTreeMap::new();
    while let Some(mut field) = multipart.next_field().await.map_err(invalid)? {
        let name = field.name().unwrap_or_default().to_owned();
        match field.file_name().map(str::to_owned) {
            Some(file_name) if name == "files" => {
                let path = std::env::temp_dir().join(format!(
                    "record-upload-{:032x}{}",
                    rand::random::<u128>(),
                    upload_extension(&file_name)
                ));
                let mut file = tokio::fs::File::create(&path).await.map_err(io)?;
                uploads.push(crate::ingest::Upload { path });
                while let Some(chunk) = field.chunk().await.map_err(invalid)? {
                    file.write_all(&chunk).await.map_err(io)?;
                }
                file.flush().await.map_err(io)?;
            }
            Some(_) => while field.chunk().await.map_err(invalid)?.is_some() {},
            None => {
                let value = field.text().await.map_err(invalid)?;
                fields.insert(name, value);
            }
        }
    }
    let count = uploads.len();
    Ok((fields, count))
}

#[cfg(not(feature = "ingest"))]
pub async fn import_files(_app: &Arc<App>, _headers: &axum::http::HeaderMap, _body: Body) -> ApiResult {
    Err(crate::peer::PeerError::Internal("this node is built without ingest".to_owned()).into())
}

async fn import_url(app: &App, request: &ApiRequest) -> ApiResult {
    let body = request.json()?;
    let fields = Fields(&body);
    let url = fields.required_string("url")?;
    assert_uri("/body/url", &url)?;
    let library_address = fields.string("library_address")?;
    let capability_id = fields.string("capability_id")?;
    app.peer
        .check_import_target(library_address.as_deref(), capability_id.as_deref())?;
    let entries = app.resolver.resolve(Some(&url)).await?;
    if entries.is_empty() {
        return Err(PeerError::Invalid(format!("no source found at {url}")).into());
    }
    accept_sources(app, &url, &entries, library_address, capability_id)
}

#[cfg(feature = "ingest")]
fn accept_sources(
    app: &App,
    url: &str,
    entries: &[serde_json::Map<String, Value>],
    library_address: Option<String>,
    capability_id: Option<String>,
) -> ApiResult {
    let sources = entries
        .iter()
        .map(crate::ingest::ResolvedSource::from_record)
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| PeerError::Internal("a resolved source has no streaming url".to_owned()))?;
    let target = crate::ingest::Target {
        library_address,
        capability_id,
    };
    let import_id = app.ingest.import_sources(url, sources, target)?;
    status(StatusCode::ACCEPTED, json!({ "import_id": import_id }))
}

#[cfg(not(feature = "ingest"))]
fn accept_sources(
    _app: &App,
    _url: &str,
    _entries: &[serde_json::Map<String, Value>],
    _library_address: Option<String>,
    _capability_id: Option<String>,
) -> ApiResult {
    Err(PeerError::Internal("this node is built without ingest".to_owned()).into())
}

/// `POST /tracks/{id}/rederive` (§6.4.4).
async fn rederive(
    app: &App,
    track_id: &str,
    library_address: Option<String>,
    capability_id: Option<String>,
) -> ApiResult {
    #[cfg(feature = "ingest")]
    {
        let target = crate::ingest::Target {
            library_address,
            capability_id,
        };
        ok(app.ingest.rederive(track_id, target).await?)
    }
    #[cfg(not(feature = "ingest"))]
    {
        let _ = (app, track_id, library_address, capability_id);
        Err(PeerError::Internal("this node is built without ingest".to_owned()).into())
    }
}

async fn resolve(app: &App, request: &ApiRequest) -> ApiResult {
    let Some(url) = request.query_one("url") else {
        return Err(ApiError::validation("/query/url", "must have required property 'url'"));
    };
    assert_uri("/query/url", url)?;
    let entries = app.resolver.resolve(Some(url)).await?;
    let Some(first) = entries.first() else {
        return Err(
            ApiError::validation("url", "resolved to no source").with_message(&format!("no source found at {url}"))
        );
    };
    ok(Value::Object(crate::resolver::to_resolver_entry(first)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges() {
        assert_eq!(byte_range(None, 100), Ok(None));
        assert_eq!(byte_range(Some("bytes=0-9"), 100), Ok(Some((0, 9))));
        assert_eq!(byte_range(Some("bytes=90-"), 100), Ok(Some((90, 99))));
        assert_eq!(byte_range(Some("bytes=-10"), 100), Ok(Some((90, 99))));
        assert_eq!(byte_range(Some("bytes=200-300"), 100), Err(()));
        assert_eq!(byte_range(Some("bytes=0-1,50-60"), 100), Ok(None));
        assert_eq!(byte_range(Some("items=0-1"), 100), Ok(None));
    }
}
