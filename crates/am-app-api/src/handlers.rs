//! REST handlers.

use std::convert::Infallible;

use am_host::auth::Principal;
use am_host::config::{ComponentRef, DriverConfig};
use am_host::message::{Flow, MessageId};
use am_host::node::NodeEvent;
use am_host::store::Query;
use am_host::{ModeProfile, Submission};
use axum::extract::{Path, Query as Q, State};
use axum::http::HeaderMap;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::Json;
use futures_util::stream::Stream;
use serde::Deserialize;
use serde_json::{json, Value};

use am_host::registry::DetectedDevice;

use crate::{ApiError, AppState};

type R<T = Value> = Result<Json<T>, ApiError>;

fn principal(st: &AppState, h: &HeaderMap) -> Result<Principal, ApiError> {
    let token = h
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or_else(|| ApiError::from(am_host::HostError::Unauthorized))?;
    st.node
        .auth()
        .by_token(token.trim())
        .ok_or_else(|| am_host::HostError::Unauthorized.into())
}

fn bearer(h: &HeaderMap) -> Option<&str> {
    h.get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
}

fn admin(st: &AppState, h: &HeaderMap) -> Result<Principal, ApiError> {
    let p = principal(st, h)?;
    if p.admin {
        Ok(p)
    } else {
        Err(ApiError::forbidden())
    }
}

fn ok() -> R {
    Ok(Json(json!({ "ok": true })))
}

pub async fn status(State(st): State<AppState>, h: HeaderMap) -> R<am_host::node::NodeStatus> {
    principal(&st, &h)?;
    Ok(Json(st.node.status()))
}

pub async fn whoami(State(st): State<AppState>, h: HeaderMap) -> R<Principal> {
    Ok(Json(principal(&st, &h)?))
}

#[derive(Deserialize)]
pub struct ListParams {
    /// `inbox`, `sent` or (admin only) `all`.
    #[serde(default)]
    view: Option<String>,
    #[serde(default)]
    after_seq: Option<u64>,
    #[serde(default)]
    limit: Option<usize>,
}

fn visible(st: &AppState, p: &Principal, r: &am_host::MessageRecord) -> bool {
    p.admin
        || r.owner.as_deref() == Some(&p.name)
        || r.flow == Flow::Inbound
        || r.is_for_node(st.node.node_id())
}

pub async fn list_messages(
    State(st): State<AppState>,
    h: HeaderMap,
    Q(q): Q<ListParams>,
) -> R<Vec<am_host::MessageRecord>> {
    let p = principal(&st, &h)?;
    let mut query = Query {
        after_seq: q.after_seq,
        limit: q.limit.unwrap_or(200).min(1000),
        ..Query::default()
    };
    match q.view.as_deref().unwrap_or("inbox") {
        "inbox" => query.inbox_of = Some(st.node.node_id().to_string()),
        "sent" => {
            query.flow = Some(Flow::Outbound);
            query.owner = Some(p.name.clone());
        }
        "all" if p.admin => {}
        other => return Err(ApiError::bad(format!("unknown view '{other}'"))),
    }
    Ok(Json(st.node.messages(&query)))
}

#[derive(Deserialize)]
pub struct SubmitBody {
    #[serde(flatten)]
    message: Submission,
    #[serde(default)]
    sender_name: Option<String>,
}

pub async fn submit(
    State(st): State<AppState>,
    h: HeaderMap,
    Json(b): Json<SubmitBody>,
) -> R<am_host::MessageRecord> {
    let p = principal(&st, &h)?;
    Ok(Json(st.node.submit(&p, b.message, b.sender_name)?))
}

pub async fn get_message(
    State(st): State<AppState>,
    h: HeaderMap,
    Path(id): Path<String>,
) -> R<am_host::MessageRecord> {
    let p = principal(&st, &h)?;
    let id = MessageId::parse(&id).ok_or_else(|| ApiError::bad("bad message id"))?;
    match st.node.message(&id) {
        Some(r) if visible(&st, &p, &r) => Ok(Json(r)),
        _ => Err(am_host::HostError::NotFound(format!("message {id}")).into()),
    }
}

/// Withdraw a message sent from this node (its sender or an admin).
pub async fn cancel_message(
    State(st): State<AppState>,
    h: HeaderMap,
    Path(id): Path<String>,
) -> R<am_host::MessageRecord> {
    let p = principal(&st, &h)?;
    let id = MessageId::parse(&id).ok_or_else(|| ApiError::bad("bad message id"))?;
    Ok(Json(st.node.cancel(&p, &id)?))
}

/// The router's state: contacts, held bundles, cancels, counters.
pub async fn router(State(st): State<AppState>, h: HeaderMap) -> R {
    principal(&st, &h)?;
    Ok(Json(st.node.forwarder_status()))
}

pub async fn events(
    State(st): State<AppState>,
    h: HeaderMap,
) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, ApiError> {
    let p = principal(&st, &h)?;
    let mut rx = st.node.subscribe();
    let node = st.node.clone();
    let stream = async_stream(move |tx| async move {
        loop {
            // End the stream on shutdown, or graceful shutdown would wait for it forever.
            let next = tokio::select! {
                () = node.stopped() => break,
                r = rx.recv() => r,
            };
            let ev = match next {
                Ok(ev) => ev,
                Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                    let _ = tx
                        .send(Event::default().event("lagged").data(n.to_string()))
                        .await;
                    continue;
                }
                Err(_) => break,
            };
            let show = match &ev {
                NodeEvent::Message { record } => {
                    p.admin
                        || record.owner.as_deref() == Some(&p.name)
                        || record.flow == Flow::Inbound
                        || record.is_for_node(node.node_id())
                }
                NodeEvent::MessageState { id, .. } => {
                    p.admin
                        || node
                            .message(id)
                            .is_some_and(|r| r.owner.as_deref() == Some(&p.name))
                }
                _ => p.admin,
            };
            if show {
                let data = serde_json::to_string(&ev).unwrap_or_default();
                if tx.send(Event::default().data(data)).await.is_err() {
                    break;
                }
            }
        }
    });
    Ok(Sse::new(stream).keep_alive(KeepAlive::default()))
}

/// A small channel-backed stream, to avoid another dependency for async generators.
fn async_stream<F, Fut>(f: F) -> impl Stream<Item = Result<Event, Infallible>>
where
    F: FnOnce(tokio::sync::mpsc::Sender<Event>) -> Fut,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let (tx, rx) = tokio::sync::mpsc::channel(64);
    tokio::spawn(f(tx));
    futures_util::stream::unfold(
        rx,
        |mut rx| async move { rx.recv().await.map(|e| (Ok(e), rx)) },
    )
}

pub async fn links(
    State(st): State<AppState>,
    h: HeaderMap,
) -> R<Vec<am_host::forwarder::LinkView>> {
    principal(&st, &h)?;
    Ok(Json(st.node.links()))
}

pub async fn interfaces(State(st): State<AppState>, h: HeaderMap) -> R {
    admin(&st, &h)?;
    Ok(Json((st.interfaces)()))
}

pub async fn profiles(State(st): State<AppState>, h: HeaderMap) -> R {
    principal(&st, &h)?;
    Ok(Json(
        json!({ "active": st.node.active_profile().id, "profiles": st.node.profiles() }),
    ))
}

pub async fn put_profile(
    State(st): State<AppState>,
    h: HeaderMap,
    Path(id): Path<String>,
    body: String,
) -> R {
    admin(&st, &h)?;
    let p = ModeProfile::from_toml(&body)?;
    if p.id != id {
        return Err(ApiError::bad(
            "profile id in the body does not match the URL",
        ));
    }
    st.node.put_profile(p)?;
    ok()
}

#[derive(Deserialize)]
pub struct IdBody {
    id: String,
}

pub async fn set_profile(State(st): State<AppState>, h: HeaderMap, Json(b): Json<IdBody>) -> R {
    admin(&st, &h)?;
    st.node.set_profile(&b.id)?;
    ok()
}

#[derive(Deserialize)]
pub struct OperatorBody {
    attended: bool,
}

pub async fn set_operator(
    State(st): State<AppState>,
    h: HeaderMap,
    Json(b): Json<OperatorBody>,
) -> R {
    admin(&st, &h)?;
    st.node.set_attended(b.attended);
    ok()
}

pub async fn amateur_info(State(st): State<AppState>, h: HeaderMap) -> R {
    principal(&st, &h)?;
    let op = st.node.config().operator;
    Ok(Json(json!({
        "enabled": op.licensed(),
        "callsign": op.callsign,
        "declared_ms": op.licence_declared_ms,
        "declaration": am_host::config::LICENCE_DECLARATION,
    })))
}

#[derive(Deserialize)]
pub struct AmateurBody {
    callsign: String,
    /// The operator accepts `LICENCE_DECLARATION`.
    declaration: bool,
    #[serde(default = "licensed")]
    profile: String,
}

fn licensed() -> String {
    "licensed".into()
}

pub async fn enable_amateur(
    State(st): State<AppState>,
    h: HeaderMap,
    Json(b): Json<AmateurBody>,
) -> R {
    admin(&st, &h)?;
    st.node
        .enable_amateur(&b.callsign, b.declaration, &b.profile)?;
    ok()
}

pub async fn disable_amateur(State(st): State<AppState>, h: HeaderMap) -> R {
    admin(&st, &h)?;
    st.node.disable_amateur("unlicensed")?;
    ok()
}

pub async fn components(State(st): State<AppState>, h: HeaderMap) -> R {
    principal(&st, &h)?;
    let cfg = st.node.config();
    Ok(Json(
        json!({ "available": st.node.component_kinds(), "active": cfg.components }),
    ))
}

pub async fn set_component(
    State(st): State<AppState>,
    h: HeaderMap,
    Path(which): Path<String>,
    Json(c): Json<ComponentRef>,
) -> R {
    admin(&st, &h)?;
    match which.as_str() {
        "policy" => st.node.set_policy(c)?,
        "forwarder" => st.node.set_forwarder(c)?,
        _ => {
            return Err(ApiError::bad(
                "only policy and forwarder can be swapped while running",
            ))
        }
    }
    ok()
}

pub async fn drivers(State(st): State<AppState>, h: HeaderMap) -> R {
    principal(&st, &h)?;
    let kinds: Vec<_> = st
        .node
        .driver_kinds()
        .into_iter()
        .map(|(kind, interface, summary)| json!({ "kind": kind, "interface": interface, "summary": summary }))
        .collect();
    Ok(Json(
        json!({ "kinds": kinds, "instances": st.node.drivers() }),
    ))
}

pub async fn detect_drivers(State(st): State<AppState>, h: HeaderMap) -> R<Vec<DetectedDevice>> {
    admin(&st, &h)?;
    Ok(Json(st.node.detect_devices().await))
}

pub async fn add_driver(
    State(st): State<AppState>,
    h: HeaderMap,
    Json(d): Json<DriverConfig>,
) -> R {
    admin(&st, &h)?;
    st.node.add_driver(d)?;
    ok()
}

pub async fn replace_driver(
    State(st): State<AppState>,
    h: HeaderMap,
    Path(name): Path<String>,
    Json(d): Json<DriverConfig>,
) -> R {
    admin(&st, &h)?;
    st.node.replace_driver(&name, d)?;
    ok()
}

pub async fn remove_driver(
    State(st): State<AppState>,
    h: HeaderMap,
    Path(name): Path<String>,
) -> R {
    admin(&st, &h)?;
    st.node.remove_driver(&name)?;
    ok()
}

pub async fn users(State(st): State<AppState>, h: HeaderMap) -> R<Vec<Principal>> {
    admin(&st, &h)?;
    Ok(Json(st.node.auth().users()))
}

/// Responder rights travel with a person across the mesh, so only a gateway grants
/// them. Admin rights are this node's alone.
fn responder_here(st: &AppState) -> Result<(), ApiError> {
    if st.node.is_gateway() {
        Ok(())
    } else {
        Err(am_host::HostError::Refused(
            "responder rights are granted at a gateway; this node is not one".into(),
        )
        .into())
    }
}

pub async fn add_user(State(st): State<AppState>, h: HeaderMap, Json(p): Json<Principal>) -> R {
    admin(&st, &h)?;
    if p.responder {
        responder_here(&st)?;
    }
    let token = st.node.auth().add_user(p)?;
    Ok(Json(json!({ "token": token })))
}

/// Body of `PUT /users/{name}`.
#[derive(serde::Deserialize)]
pub struct UserEdit {
    admin: bool,
    responder: bool,
    /// Omitted: keep the current full name.
    #[serde(default)]
    full_name: Option<String>,
}

pub async fn update_user(
    State(st): State<AppState>,
    h: HeaderMap,
    Path(name): Path<String>,
    Json(r): Json<UserEdit>,
) -> R {
    admin(&st, &h)?;
    let auth = st.node.auth();
    let was = auth.users().into_iter().find(|u| u.name == name);
    if r.responder && !was.as_ref().is_some_and(|u| u.responder) {
        responder_here(&st)?;
    }
    let full_name = match r.full_name {
        Some(f) => f,
        None => was.map(|u| u.full_name).unwrap_or_default(),
    };
    auth.update_user(Principal {
        name,
        full_name,
        admin: r.admin,
        responder: r.responder,
        person: None,
    })?;
    ok()
}

/// Give a user a new token; the old one stops working at once.
pub async fn new_user_token(
    State(st): State<AppState>,
    h: HeaderMap,
    Path(name): Path<String>,
) -> R {
    admin(&st, &h)?;
    let token = st.node.auth().new_token(&name)?;
    Ok(Json(json!({ "token": token })))
}

pub async fn remove_user(State(st): State<AppState>, h: HeaderMap, Path(name): Path<String>) -> R {
    admin(&st, &h)?;
    st.node.auth().remove_user(&name)?;
    ok()
}

pub async fn config(State(st): State<AppState>, h: HeaderMap) -> Result<String, ApiError> {
    admin(&st, &h)?;
    toml::to_string_pretty(&st.node.config()).map_err(|e| ApiError::bad(e.to_string()))
}

pub async fn save_config(State(st): State<AppState>, h: HeaderMap) -> R {
    admin(&st, &h)?;
    let path = st.node.save_config()?;
    Ok(Json(json!({ "saved": path })))
}

#[derive(Deserialize)]
pub struct SignInBody {
    /// The archive file, base64.
    archive: String,
    password: String,
    /// Recovery card code, if the archive needs it.
    #[serde(default)]
    card: Option<String>,
    /// The person's choice to be listed in this node's directory. Ticked unless they
    /// untick it.
    #[serde(default = "yes")]
    list_in_directory: bool,
}

fn yes() -> bool {
    true
}

/// Sign a person in from their archive. Needs no token: the archive and password are
/// the credentials. Returns the principal and the session token.
pub async fn person_sign_in(
    State(st): State<AppState>,
    Json(b): Json<SignInBody>,
) -> R<am_host::SignedIn> {
    use base64::Engine as _;
    let archive = base64::engine::general_purpose::STANDARD
        .decode(b.archive.trim())
        .map_err(|_| am_host::HostError::Refused("archive is not base64".into()))?;
    let node = st.node.clone();
    let signed = tokio::task::spawn_blocking(move || {
        node.sign_in(&am_host::SignIn {
            archive: &archive,
            password: b.password.as_bytes(),
            card: b.card.as_deref(),
            list_in_directory: b.list_in_directory,
        })
    })
    .await
    .map_err(|e| am_host::HostError::Refused(format!("sign-in task: {e}")))??;
    Ok(Json(signed))
}

/// End the caller's person session and erase its keys.
pub async fn person_sign_out(State(st): State<AppState>, h: HeaderMap) -> R {
    let token = bearer(&h).ok_or(am_host::HostError::Unauthorized)?;
    if st.node.persons().sign_out(token) {
        ok()
    } else {
        Err(am_host::HostError::Unauthorized.into())
    }
}

/// Persons signed in here (admin only): handles, not where they came from.
pub async fn persons(State(st): State<AppState>, h: HeaderMap) -> R<Vec<Principal>> {
    admin(&st, &h)?;
    Ok(Json(st.node.persons().signed_in()))
}

/// The caller's identity document, base64, to show as a QR code or give to a contact.
pub async fn person_identity(State(st): State<AppState>, h: HeaderMap) -> R {
    use base64::Engine as _;
    let token = bearer(&h).ok_or(am_host::HostError::Unauthorized)?;
    let doc = st
        .node
        .persons()
        .identity_doc(token)
        .ok_or(am_host::HostError::Unauthorized)?;
    let address = doc.handle().address();
    let identity_id = am_host::util::hex(&doc.identity_id().0);
    Ok(Json(json!({
        "address": address,
        "handle": doc.handle().as_str(),
        "identity_id": identity_id,
        "fingerprint": am_host::am_identity::fingerprint(&doc.identity_id()),
        "listed": st.node.directory().is_listed(&identity_id),
        "address_qr": am_host::qr::encode(&address)?,
        "document": base64::engine::general_purpose::STANDARD.encode(doc.encode()),
    })))
}

#[derive(Deserialize)]
pub struct ListedBody {
    listed: bool,
}

/// The caller's own choice to be listed in this node's directory, or not.
pub async fn person_listing(
    State(st): State<AppState>,
    h: HeaderMap,
    Json(b): Json<ListedBody>,
) -> R {
    let p = principal(&st, &h)?;
    let person = p.person.ok_or_else(|| {
        am_host::HostError::Refused("only a signed-in person can be listed".into())
    })?;
    st.node
        .set_own_listing(bearer(&h).unwrap_or_default(), &person, b.listed);
    Ok(Json(json!({ "listed": b.listed })))
}

#[derive(Deserialize)]
pub struct DirectoryParams {
    /// A name (`janesmith`), handle or address.
    q: String,
}

/// Look up listed people by name: their full addresses, fingerprints and full names.
pub async fn directory(
    State(st): State<AppState>,
    h: HeaderMap,
    Q(p): Q<DirectoryParams>,
) -> Result<(HeaderMap, Json<Vec<Value>>), ApiError> {
    principal(&st, &h)?;
    let (found, asked) = st.node.lookup(&p.q);
    let mut headers = HeaderMap::new();
    if asked {
        // Not a gateway: the lookup also went to the gateways over the mesh.
        headers.insert(
            "x-aegis-asked-gateways",
            axum::http::HeaderValue::from_static("1"),
        );
    }
    Ok((
        headers,
        Json(found.iter().map(am_host::DirectoryEntry::public).collect()),
    ))
}

/// Every directory entry, listed or not (admin only).
pub async fn directory_entries(
    State(st): State<AppState>,
    h: HeaderMap,
) -> R<Vec<am_host::DirectoryEntry>> {
    admin(&st, &h)?;
    Ok(Json(st.node.directory().entries()))
}

#[derive(Deserialize)]
pub struct EntryEdit {
    #[serde(default)]
    listed: Option<bool>,
    #[serde(default)]
    full_name: Option<String>,
}

/// An admin lists, unlists or renames a person: gateways are trusted nodes, and the
/// person may never come back to this one to do it themselves.
pub async fn edit_directory_entry(
    State(st): State<AppState>,
    h: HeaderMap,
    Path(id): Path<String>,
    Json(b): Json<EntryEdit>,
) -> R {
    let by = admin(&st, &h)?;
    let full_name = b
        .full_name
        .as_deref()
        .map(am_host::directory::clean_full_name)
        .transpose()?;
    let found = st.node.directory().update(&id, |e| {
        if let Some(l) = b.listed {
            e.listed = l;
        }
        if let Some(f) = full_name {
            e.full_name = f;
        }
    });
    if !found {
        return Err(am_host::HostError::NotFound(format!("directory entry {id}")).into());
    }
    tracing::info!(admin = %by.name, entry = %id, "directory entry changed by an admin");
    ok()
}

/// An admin forgets a person's directory entry.
pub async fn remove_directory_entry(
    State(st): State<AppState>,
    h: HeaderMap,
    Path(id): Path<String>,
) -> R {
    let by = admin(&st, &h)?;
    if !st.node.directory().remove(&id) {
        return Err(am_host::HostError::NotFound(format!("directory entry {id}")).into());
    }
    tracing::info!(admin = %by.name, entry = %id, "directory entry removed by an admin");
    ok()
}

#[derive(Deserialize)]
pub struct NewPersonBody {
    #[serde(default)]
    full_name: String,
    /// The handle's name part.
    name: String,
    password: String,
    #[serde(default)]
    card_factor: bool,
    #[serde(default = "yes")]
    list_in_directory: bool,
}

/// Create a person identity at the desk (admin only). Returns the archive file (base64)
/// to hand to the person, their address with a QR code, and the recovery code.
pub async fn create_person(
    State(st): State<AppState>,
    h: HeaderMap,
    Json(b): Json<NewPersonBody>,
) -> R {
    use base64::Engine as _;
    admin(&st, &h)?;
    let node = st.node.clone();
    let p = tokio::task::spawn_blocking(move || {
        node.create_person(&am_host::NewPerson {
            full_name: &b.full_name,
            name: &b.name,
            password: &b.password,
            card_factor: b.card_factor,
            list_in_directory: b.list_in_directory,
        })
    })
    .await
    .map_err(|e| am_host::HostError::Refused(format!("create task: {e}")))??;
    let handle = p.address.split('@').next().unwrap_or_default().to_string();
    Ok(Json(json!({
        "address": p.address,
        "fingerprint": p.fingerprint,
        "identity_id": p.identity_id,
        "recovery_code": p.recovery_code,
        "card_factor": b.card_factor,
        "listed": b.list_in_directory,
        "address_qr": am_host::qr::encode(&p.address)?,
        "file_name": format!("{handle}.aegis"),
        "archive": base64::engine::general_purpose::STANDARD.encode(&p.archive),
    })))
}
