//! REST handlers.

use std::convert::Infallible;

use am_host::auth::Principal;
use am_host::config::{ComponentRef, DriverConfig};
use am_host::message::{Flow, MessageId};
use am_host::node::NodeEvent;
use am_host::store::Query;
use am_host::{CarrierClass, InterfaceKind, ModeProfile, Submission};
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
    may_see(&st.node, p, r)
}

/// Mail to a person is for its sender and that person alone, not even an admin; the rest
/// of what arrives is for everyone signed in.
fn may_see(node: &am_host::Node, p: &Principal, r: &am_host::MessageRecord) -> bool {
    let own = r.owner.as_deref() == Some(&p.name);
    if r.is_personal() {
        return own || r.is_for_person(p);
    }
    p.admin || own || r.flow == Flow::Inbound || r.is_for_node(node.node_id())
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
        reader: Some(p.clone()),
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
    /// A typed form to send instead of `body`.
    #[serde(default)]
    form: Option<FormInput>,
}

/// A form as a client fills it in: field name to value. Text and choice fields take
/// strings, time and count fields numbers (Unix seconds for times); a time field also
/// takes `"now"`. Empty strings are left out.
#[derive(Deserialize)]
pub struct FormInput {
    kind: String,
    fields: std::collections::BTreeMap<String, Value>,
}

fn build_form(f: &FormInput) -> Result<am_forms::Form, ApiError> {
    use am_forms::{FieldType, Form, FormKind, Value as V};
    let kind = FormKind::ALL
        .into_iter()
        .find(|k| k.name() == f.kind)
        .ok_or_else(|| ApiError::bad(format!("unknown form {:?}", f.kind)))?;
    let mut form = Form::new(kind);
    let bad = |e: am_forms::FormError| ApiError::bad(e.to_string());
    for (name, v) in &f.fields {
        let def = kind
            .field(name)
            .ok_or_else(|| ApiError::bad(format!("no field {name:?} in this form")))?;
        match (def.ty, v) {
            (_, Value::Null) => {}
            (_, Value::String(t)) if t.trim().is_empty() => {}
            (FieldType::Text(_), Value::String(t)) => {
                form.text(name, t).map_err(bad)?;
            }
            (FieldType::Choice(_), Value::String(t)) => {
                form.choose(name, t).map_err(bad)?;
            }
            (FieldType::Time, Value::String(t)) if t == "now" => {
                let now = am_host::util::now_ms() / 1000;
                form.set(name, V::Time(now)).map_err(bad)?;
            }
            (FieldType::Time, Value::Number(n)) if n.as_u64().is_some() => {
                form.set(name, V::Time(n.as_u64().unwrap_or(0)))
                    .map_err(bad)?;
            }
            (FieldType::Count, Value::Number(n)) if n.as_u64().is_some() => {
                form.set(name, V::Count(n.as_u64().unwrap_or(0)))
                    .map_err(bad)?;
            }
            _ => return Err(ApiError::bad(format!("field {name}: wrong type"))),
        }
    }
    Ok(form)
}

/// The forms this node can send, with their public field tables.
pub async fn forms(State(st): State<AppState>, h: HeaderMap) -> R<Value> {
    principal(&st, &h)?;
    use am_forms::FieldType;
    let forms: Vec<Value> = am_forms::FormKind::ALL
        .into_iter()
        .map(|k| {
            let fields: Vec<Value> = k
                .fields()
                .iter()
                .map(|d| {
                    let (ty, max, choices) = match d.ty {
                        FieldType::Text(m) => ("text", Some(m), None),
                        FieldType::Time => ("time", None, None),
                        FieldType::Count => ("count", None, None),
                        FieldType::Choice(c) => ("choice", None, Some(c)),
                    };
                    json!({"name": d.name, "label": d.label, "type": ty, "required": d.required,
                           "max": max, "choices": choices})
                })
                .collect();
            json!({"kind": k.name(), "title": k.title(), "class": k.class(), "fields": fields})
        })
        .collect();
    Ok(Json(json!(forms)))
}

pub async fn submit(
    State(st): State<AppState>,
    h: HeaderMap,
    Json(b): Json<SubmitBody>,
) -> R<am_host::MessageRecord> {
    let p = principal(&st, &h)?;
    let mut message = b.message;
    if let Some(f) = &b.form {
        let form = build_form(f)?;
        message.body = form.to_text();
        message.content_type = am_host::message::FORM_CONTENT_TYPE.into();
    }
    Ok(Json(st.node.submit(&p, message, b.sender_name)?))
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
    if st.node.message(&id).is_some_and(|r| !visible(&st, &p, &r)) {
        return Err(am_host::HostError::NotFound(format!("message {id}")).into());
    }
    Ok(Json(st.node.cancel(&p, &id)?))
}

/// The router's state: contacts, held bundles, cancels, counters.
pub async fn router(State(st): State<AppState>, h: HeaderMap) -> R {
    principal(&st, &h)?;
    Ok(Json(st.node.forwarder_status()))
}

#[derive(Deserialize)]
pub struct PointQuery {
    lat: f64,
    lng: f64,
}

/// The H3 cells at a point, for addressing area messages from the gateway map: the
/// area cell (resolution 5, about 17 km) and the region (resolution 3, about 120 km),
/// each with its outline, and the Maidenhead locator.
pub async fn geo_cell(State(st): State<AppState>, h: HeaderMap, Q(q): Q<PointQuery>) -> R {
    use am_geo::Cell;
    principal(&st, &h)?;
    if !((-90.0..=90.0).contains(&q.lat) && (-180.0..=180.0).contains(&q.lng)) {
        return Err(ApiError::bad("latitude or longitude out of range"));
    }
    let cell = |res: u8| -> Result<Value, ApiError> {
        let c = Cell::from_lat_lng(q.lat, q.lng, res)
            .map_err(|_| ApiError::bad("latitude or longitude out of range"))?;
        let (lat, lng) = c.center();
        Ok(json!({
            "cell": format!("{:x}", c.to_u64()),
            "center": [lat, lng],
            "area_km2": c.area_km2().round(),
            "outline": c.boundary().iter().map(|(a, o)| [*a, *o]).collect::<Vec<_>>(),
        }))
    };
    Ok(Json(json!({
        "lat": q.lat,
        "lng": q.lng,
        "area": cell(Cell::AREA_RES)?,
        "region": cell(Cell::REGION_RES)?,
        "maidenhead": am_geo::maidenhead(q.lat, q.lng, 3).ok(),
    })))
}

#[derive(Deserialize)]
pub struct LogQuery {
    limit: Option<usize>,
}

/// The radio log: stations worked on radio links, and a timeline of frames.
pub async fn radio_log(State(st): State<AppState>, h: HeaderMap, Q(q): Q<LogQuery>) -> R {
    principal(&st, &h)?;
    // The router keeps at most 2,000 timeline entries.
    let limit = q.limit.unwrap_or(500).min(2000);
    Ok(Json(st.node.radio_log(limit)))
}

/// The radio log's amateur contacts as an ADIF file, for the operator's logging
/// program (see [`adif_contacts`]).
pub async fn radio_log_adif(
    State(st): State<AppState>,
    h: HeaderMap,
) -> Result<impl axum::response::IntoResponse, ApiError> {
    principal(&st, &h)?;
    let station = st
        .node
        .config()
        .operator
        .callsign
        .filter(|c| !c.is_empty())
        .ok_or_else(|| ApiError::bad("no operator callsign: amateur contacts need one"))?;
    let log = st.node.radio_log(0);
    let text = am_rig::adif::log(
        "AegisMANET",
        env!("CARGO_PKG_VERSION"),
        &adif_contacts(&log, &station),
    );
    Ok((
        [
            (
                axum::http::header::CONTENT_TYPE,
                "text/plain; charset=utf-8",
            ),
            (
                axum::http::header::CONTENT_DISPOSITION,
                "attachment; filename=\"aegismanet.adi\"",
            ),
        ],
        text,
    ))
}

/// Contacts for ADIF from the radio log view: one per station that has a callsign,
/// was worked both ways (`two-way` or `confirmed`) on an amateur link, and whose last
/// link reports one frequency. A record runs from when the station was first logged to
/// when it was last heard; `RST_RCVD` is the last SNR in dB, where the driver measured
/// one. No message content goes into the file.
#[must_use]
pub fn adif_contacts(log: &Value, station_call: &str) -> Vec<am_rig::adif::Contact> {
    let links: std::collections::HashMap<&str, &Value> = log["radio_links"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|l| Some((l["id"].as_str()?, l)))
        .collect();
    let mut out: Vec<am_rig::adif::Contact> = log["stations"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|s| matches!(s["status"].as_str(), Some("two-way" | "confirmed")))
        .filter_map(|s| {
            let call = s["callsign"].as_str()?;
            let link = links.get(s["last_link"].as_str()?)?;
            if link["carrier"] != "amateur" {
                return None;
            }
            // Where the contact was made: the frequency of the last frame sent to the
            // station (a working slot, say), else the link's.
            let freq_hz = s["frequency_hz"]
                .as_u64()
                .or_else(|| link["frequency_hz"].as_u64())?;
            let start = s["first_ms"].as_u64()? / 1000;
            let end = s["last_heard_ms"].as_u64().map(|ms| ms / 1000);
            Some(am_rig::adif::Contact {
                call: call.to_string(),
                station_call: station_call.to_string(),
                start_unix: start,
                end_unix: end.filter(|e| *e >= start),
                freq_hz,
                // AX.25 packet through a TNC, the only amateur radio link so far.
                mode: "PKT".into(),
                submode: None,
                rst_sent: None,
                rst_rcvd: s["snr_db"].as_f64().map(|x| format!("{:.0}", x)),
            })
        })
        .collect();
    out.sort_by_key(|c| c.start_unix);
    out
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
                NodeEvent::Message { record } => may_see(&node, &p, record),
                NodeEvent::MessageState { id, .. } => node.message(id).map_or(p.admin, |r| {
                    r.owner.as_deref() == Some(&p.name) || (p.admin && !r.is_personal())
                }),
                // Alerts come from inbound messages: whoever may read one hears of it.
                NodeEvent::Alert { id, .. } => {
                    node.message(id).is_none_or(|r| may_see(&node, &p, &r))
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

#[derive(Deserialize)]
pub struct TransmitBody {
    enabled: bool,
}

/// Set a link to receive only (`enabled: false`) or back to normal (admin, issue 72).
/// Takes effect at once: what waits in the link's queue is dropped. Kept across
/// restarts.
pub async fn set_link_transmit(
    State(st): State<AppState>,
    h: HeaderMap,
    Path(id): Path<String>,
    Json(b): Json<TransmitBody>,
) -> R {
    admin(&st, &h)?;
    st.node.set_receive_only(&id, !b.enabled)?;
    Ok(Json(json!(st.node.radio_controls())))
}

/// Drop everything waiting in a link's transmit queue (admin, issue 72).
pub async fn flush_link(State(st): State<AppState>, h: HeaderMap, Path(id): Path<String>) -> R {
    admin(&st, &h)?;
    let units = st.node.flush_link(&id)?;
    Ok(Json(json!({ "flushed": units })))
}

/// Identify the station on a link now (admin, issue 72).
pub async fn send_ident(State(st): State<AppState>, h: HeaderMap, Path(id): Path<String>) -> R {
    admin(&st, &h)?;
    st.node
        .link_command(&id, am_host::forwarder::OperatorCommand::SendIdent)?;
    ok()
}

/// Leave any working slot and return to the calling channel (admin, issue 72).
pub async fn calling_channel(
    State(st): State<AppState>,
    h: HeaderMap,
    Path(id): Path<String>,
) -> R {
    admin(&st, &h)?;
    st.node
        .link_command(&id, am_host::forwarder::OperatorCommand::CallingChannel)?;
    ok()
}

/// Radio silence and the links set to receive only.
pub async fn radio_controls(State(st): State<AppState>, h: HeaderMap) -> R {
    principal(&st, &h)?;
    Ok(Json(json!(st.node.radio_controls())))
}

#[derive(Deserialize)]
pub struct SilenceBody {
    on: bool,
}

/// Order or lift radio silence (admin, issue 72): no radio link transmits, and what
/// waits in their queues is dropped at once. Kept across restarts.
pub async fn set_radio_silence(
    State(st): State<AppState>,
    h: HeaderMap,
    Json(b): Json<SilenceBody>,
) -> R {
    admin(&st, &h)?;
    st.node.set_radio_silence(b.on)?;
    Ok(Json(json!(st.node.radio_controls())))
}

/// Counters in the Prometheus text format (issue 72).
pub async fn metrics(
    State(st): State<AppState>,
    h: HeaderMap,
) -> Result<impl axum::response::IntoResponse, ApiError> {
    principal(&st, &h)?;
    let status = serde_json::to_value(st.node.status()).unwrap_or(Value::Null);
    let text = crate::metrics::render(&status, &st.node.forwarder_status());
    Ok((
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        text,
    ))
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
pub struct MeshModeBody {
    mode: am_host::profile::MeshMode,
}

/// Declare or end an emergency (admin). The licence state is kept, so a node in amateur
/// mode moves between `licensed` and `licensed-emergency` and keeps its amateur links.
pub async fn set_mesh_mode(
    State(st): State<AppState>,
    h: HeaderMap,
    Json(b): Json<MeshModeBody>,
) -> R {
    admin(&st, &h)?;
    let profile = st.node.set_mesh_mode(b.mode)?;
    Ok(Json(json!({ "profile": profile })))
}

#[derive(Deserialize)]
pub struct NameBody {
    name: String,
}

/// Rename this node (admin). The name is checked and returned as stored.
pub async fn set_name(State(st): State<AppState>, h: HeaderMap, Json(b): Json<NameBody>) -> R {
    admin(&st, &h)?;
    let name = st.node.set_name(&b.name)?;
    Ok(Json(json!({ "name": name })))
}

#[derive(Deserialize)]
pub struct PositionBody {
    /// Latitude and longitude in degrees, or a Maidenhead locator; empty: none.
    place: String,
}

/// Say where this node is (admin). Returns the position taken.
pub async fn set_position(
    State(st): State<AppState>,
    h: HeaderMap,
    Json(b): Json<PositionBody>,
) -> R {
    admin(&st, &h)?;
    let text = b.place.trim();
    let position = if text.is_empty() {
        None
    } else {
        Some(am_geo::parse_place(text).map_err(|_| {
            ApiError::bad(
                "write latitude and longitude, such as 39.47, -0.38, or a locator, such as IM99tl",
            )
        })?)
    };
    // About 10 m: a locator's middle has no end of digits.
    let position = position.map(|(a, o)| [a, o].map(|x| (x * 1e4).round() / 1e4));
    st.node.set_position(position)?;
    Ok(Json(json!({ "position": position })))
}

/// An invitation into the mesh, to give to someone who sets up a node. It names this
/// node's addresses, so it is for the admin.
pub async fn invitation(State(st): State<AppState>, h: HeaderMap) -> R {
    admin(&st, &h)?;
    let text = st
        .node
        .gateway()
        .lock()
        .map(|g| g.invitation.clone())
        .unwrap_or_default();
    let qr = (!text.is_empty())
        .then(|| am_host::qr::encode(&text).ok())
        .flatten();
    Ok(Json(json!({ "invitation": text, "qr": qr })))
}

#[derive(Deserialize)]
pub struct JoinBody {
    invitation: String,
}

/// Take an invitation (admin): the backbone driver connects to the nodes in it.
pub async fn join(State(st): State<AppState>, h: HeaderMap, Json(b): Json<JoinBody>) -> R {
    admin(&st, &h)?;
    let text: String = b.invitation.split_whitespace().collect();
    if !text.starts_with("aegisjoin1:") || text.len() > 4096 {
        return Err(am_host::HostError::Refused(
            "this is not an invitation: one starts with aegisjoin1:".into(),
        )
        .into());
    }
    let gateway = st.node.gateway();
    let mut g = gateway
        .lock()
        .map_err(|_| am_host::HostError::Refused("the node is busy".into()))?;
    if !g.driver {
        return Err(am_host::HostError::Refused(
            "switch the backbone driver on first (Drivers page)".into(),
        )
        .into());
    }
    g.join = Some(text);
    drop(g);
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

/// Attended or unattended operation, and what each amateur link does unattended: the
/// links that are up, and choices kept for links or drivers that are not.
pub async fn operator(State(st): State<AppState>, h: HeaderMap) -> R {
    principal(&st, &h)?;
    let op = st.node.config().operator;
    let mut links: Vec<Value> = Vec::new();
    let up: Vec<String> = st
        .node
        .links()
        .into_iter()
        .filter(|l| l.caps.carrier == CarrierClass::Amateur)
        .map(|l| l.id)
        .collect();
    for id in &up {
        links.push(json!({ "link": id, "mode": op.unattended_for(id), "up": true }));
    }
    for (id, mode) in &op.unattended_links {
        // A driver's entry is what its links show, unless they have their own.
        let shown = up
            .iter()
            .any(|l| l == id || l.split_once('/').is_some_and(|(i, _)| i == id));
        if !shown {
            links.push(json!({ "link": id, "mode": mode, "up": false }));
        }
    }
    Ok(Json(json!({
        "attended": op.attended,
        "unattended": op.unattended,
        "third_party": op.third_party,
        "links": links,
    })))
}

#[derive(Deserialize)]
pub struct UnattendedBody {
    /// Link id or driver name; without one, every amateur link with no choice of its own.
    #[serde(default)]
    link: Option<String>,
    mode: am_host::config::UnattendedMode,
}

/// Choose what amateur links do in unattended operation (admin).
pub async fn set_unattended(
    State(st): State<AppState>,
    h: HeaderMap,
    Json(b): Json<UnattendedBody>,
) -> R {
    admin(&st, &h)?;
    st.node.set_unattended(b.link.as_deref(), b.mode)?;
    ok()
}

/// The receive volume of each radio with a sound input, and the range to aim for.
pub async fn audio(State(st): State<AppState>, h: HeaderMap) -> R {
    use am_host::audio::{AIM, FULL, HIGH, LOW, QUIET};
    principal(&st, &h)?;
    Ok(Json(json!({
        "quiet": QUIET, "low": LOW, "aim": AIM, "high": HIGH, "full": FULL,
        "radios": st.node.audio(),
    })))
}

/// The computer's sound inputs (admin); `inputs` is null if this build cannot use any.
pub async fn audio_inputs(State(st): State<AppState>, h: HeaderMap) -> R {
    admin(&st, &h)?;
    let node = st.node.clone();
    let inputs = tokio::task::spawn_blocking(move || node.sound_inputs())
        .await
        .map_err(|e| am_host::HostError::Refused(format!("sound inputs: {e}")))??;
    Ok(Json(json!({ "inputs": inputs })))
}

/// Choose the sound input a radio is on, and automatic gain (admin). `null`: none.
pub async fn set_audio(
    State(st): State<AppState>,
    h: HeaderMap,
    Path(driver): Path<String>,
    Json(b): Json<Option<am_host::audio::AudioConfig>>,
) -> R {
    admin(&st, &h)?;
    st.node.set_audio(&driver, b)?;
    ok()
}

#[derive(Deserialize)]
pub struct GainBody {
    /// 0.0 to 1.0.
    gain: f32,
}

/// Set the gain of the sound input a radio is on (admin).
pub async fn set_audio_gain(
    State(st): State<AppState>,
    h: HeaderMap,
    Path(driver): Path<String>,
    Json(b): Json<GainBody>,
) -> R {
    admin(&st, &h)?;
    let node = st.node.clone();
    tokio::task::spawn_blocking(move || node.set_audio_gain(&driver, b.gain))
        .await
        .map_err(|e| am_host::HostError::Refused(format!("gain: {e}")))??;
    ok()
}

#[derive(Deserialize)]
pub struct ThirdPartyBody {
    /// `emergency`, `always` or `never`.
    carry: am_host::config::ThirdPartyTraffic,
}

/// Choose whether amateur links carry messages for people without a licence (admin).
pub async fn set_third_party(
    State(st): State<AppState>,
    h: HeaderMap,
    Json(b): Json<ThirdPartyBody>,
) -> R {
    admin(&st, &h)?;
    st.node.set_third_party(b.carry);
    ok()
}

/// Every profile's frequency table, and the attached radios with the segments their own
/// driver settings give them.
pub async fn frequencies(State(st): State<AppState>, h: HeaderMap) -> R {
    principal(&st, &h)?;
    let mode = st.node.config().mode;
    let (region, changes) = (mode.region, mode.frequencies);
    let profiles: Vec<_> = st
        .node
        .profiles()
        .iter()
        .map(|p| {
            let carriers: Vec<_> = [CarrierClass::LicenceFree, CarrierClass::Amateur]
                .into_iter()
                .filter(|&c| p.legal_rule(c).permitted)
                .collect();
            json!({
                "id": p.id,
                "title": p.title,
                "description": p.description,
                "carriers": carriers,
                "rows": am_host::frequencies::table(p, region, changes.get(&p.id)),
            })
        })
        .collect();
    let radios: Vec<_> = st
        .node
        .links()
        .into_iter()
        .filter(|l| {
            l.caps.interface == InterfaceKind::AttachedRadio
                && matches!(
                    l.caps.carrier,
                    CarrierClass::Amateur | CarrierClass::LicenceFree
                )
        })
        .map(|l| {
            json!({
                "link": l.id,
                "carrier": l.caps.carrier,
                "frequency_hz": l.caps.frequencies.first().map(|f| f.low_hz),
                "own": l.caps.segments,
                "may_transmit": l.envelope.may_transmit,
                "reasons": l.envelope.reasons,
            })
        })
        .collect();
    Ok(Json(json!({
        "active": st.node.active_profile().id,
        "channel_plan": am_host::frequencies::channel_plan_version(),
        "radio_types": am_host::frequencies::RadioType::ALL
            .iter()
            .map(|t| json!({ "id": t, "title": t.title(), "control": t.control(), "modem": t.is_modem(), "covers": t.covers() }))
            .collect::<Vec<_>>(),
        "region": region,
        "regions": am_host::frequencies::Region::ALL
            .iter()
            .map(|(id, title)| json!({ "id": id, "title": title }))
            .collect::<Vec<_>>(),
        "profiles": profiles,
        "radios": radios,
    })))
}

#[derive(Deserialize)]
pub struct RegionBody {
    /// Null: not set.
    region: Option<am_host::frequencies::Region>,
}

/// Choose the region, or clear it (admin): which plan rows start switched on.
pub async fn set_region(State(st): State<AppState>, h: HeaderMap, Json(b): Json<RegionBody>) -> R {
    admin(&st, &h)?;
    st.node.set_region(b.region);
    ok()
}

/// Replace the operator's part of a profile's frequency table (admin): which Aegis plan
/// rows are switched on or off, and the operator's own rows.
pub async fn set_frequencies(
    State(st): State<AppState>,
    h: HeaderMap,
    Path(profile): Path<String>,
    Json(b): Json<am_host::frequencies::ProfileFrequencies>,
) -> R {
    admin(&st, &h)?;
    st.node.set_frequencies(&profile, b)?;
    ok()
}

pub async fn amateur_info(State(st): State<AppState>, h: HeaderMap) -> R {
    let p = principal(&st, &h)?;
    let op = st.node.config().operator;
    Ok(Json(json!({
        "enabled": op.licensed(),
        // The part that packet radio (AX.25) addresses carry.
        "home_call": op.callsign.as_deref().map(am_host::station_id::home_call),
        "callsign": op.callsign,
        // The caller is the operator: the station's callsign follows their profile's.
        "own": p.person.is_some_and(|x| st.node.is_station_operator(&x.identity_id)),
        "declared_ms": op.licence_declared_ms,
        "declaration": am_host::config::LICENCE_DECLARATION,
    })))
}

#[derive(Deserialize)]
pub struct AmateurBody {
    /// Saved as the caller's own callsign. Absent: the one on their profile is used.
    #[serde(default)]
    callsign: Option<String>,
    /// The operator accepts `LICENCE_DECLARATION`.
    declaration: bool,
    /// Default `licensed`, or no change if amateur mode is on already.
    #[serde(default)]
    profile: Option<String>,
}

/// The caller becomes the station's operator, with their own callsign on air.
pub async fn enable_amateur(
    State(st): State<AppState>,
    h: HeaderMap,
    Json(b): Json<AmateurBody>,
) -> R {
    let person = admin(&st, &h)?.person.ok_or_else(|| {
        am_host::HostError::Refused("only a signed-in person has a callsign".into())
    })?;
    st.node.enable_amateur_as(
        &person.identity_id,
        b.callsign.as_deref(),
        b.declaration,
        b.profile.as_deref(),
    )?;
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

/// Which radios these changes would take from silent to transmitting (admin). Nothing is
/// applied: the web page asks this before it applies them.
pub async fn transmit_check(
    State(st): State<AppState>,
    h: HeaderMap,
    Json(b): Json<am_host::proposal::Proposal>,
) -> R {
    admin(&st, &h)?;
    Ok(Json(
        json!({ "starting": st.node.would_start_transmitting(b)? }),
    ))
}

pub async fn drivers(State(st): State<AppState>, h: HeaderMap) -> R {
    principal(&st, &h)?;
    let kinds: Vec<_> = st
        .node
        .driver_kinds()
        .into_iter()
        .map(|k| json!({ "kind": k.kind, "interface": k.interface, "summary": k.summary, "auto": k.auto }))
        .collect();
    Ok(Json(
        json!({ "kinds": kinds, "instances": st.node.drivers() }),
    ))
}

pub async fn detect_drivers(State(st): State<AppState>, h: HeaderMap) -> R<Vec<DetectedDevice>> {
    admin(&st, &h)?;
    Ok(Json(st.node.detect_devices().await))
}

/// The software TNCs that a driver of this name could run, with their default startup
/// commands and where they were found (admin). The driver need not exist yet.
pub async fn tnc_programs(State(st): State<AppState>, h: HeaderMap, Path(name): Path<String>) -> R {
    admin(&st, &h)?;
    let node = st.node.clone();
    let programs = tokio::task::spawn_blocking(move || node.tnc_programs(&name))
        .await
        .map_err(|e| am_host::HostError::Refused(format!("software TNCs: {e}")))?;
    Ok(Json(json!({ "programs": programs })))
}

/// The latest lines printed by the software TNCs that drivers run (admin): they show
/// traffic heard from other stations.
pub async fn program_output(State(st): State<AppState>, h: HeaderMap) -> R {
    admin(&st, &h)?;
    Ok(Json(json!({ "lines": st.node.program_output() })))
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

/// Everyone known at this node (admin only): the node admin, people who signed in or
/// were created here, and whether each has admin rights or an archive kept here.
pub async fn people(State(st): State<AppState>, h: HeaderMap) -> R<Vec<am_host::node::PersonView>> {
    admin(&st, &h)?;
    Ok(Json(st.node.people()))
}

/// Body of `PUT /people/{id}`.
#[derive(Deserialize)]
pub struct PersonEdit {
    admin: bool,
}

/// Give a person admin rights on this node, or take them away (admin only).
pub async fn edit_person(
    State(st): State<AppState>,
    h: HeaderMap,
    Path(id): Path<String>,
    Json(b): Json<PersonEdit>,
) -> R {
    let by = admin(&st, &h)?;
    if by.person.as_ref().is_some_and(|p| p.identity_id == id) && !b.admin {
        return Err(
            am_host::HostError::Refused("you cannot remove your own admin rights".into()).into(),
        );
    }
    st.node.set_admin(&id, b.admin)?;
    tracing::info!(admin = %by.name, person = %id, granted = b.admin, "admin rights changed");
    ok()
}

/// Forget a person at this node: directory entry, kept archive, admin rights, sessions
/// (admin only).
pub async fn forget_person(State(st): State<AppState>, h: HeaderMap, Path(id): Path<String>) -> R {
    let by = admin(&st, &h)?;
    if !st.node.forget_person(&id)? {
        return Err(am_host::HostError::NotFound(format!("person {id}")).into());
    }
    tracing::info!(admin = %by.name, person = %id, "person forgotten at this node");
    ok()
}

/// Body of `POST /persons/me/archive` and `POST /people/archive`.
#[derive(Deserialize)]
pub struct KeepBody {
    /// The archive file, base64.
    archive: String,
    /// Its password: checked, not kept.
    password: String,
    #[serde(default)]
    card: Option<String>,
}

async fn keep(st: &AppState, b: KeepBody, only: Option<String>) -> R {
    use base64::Engine as _;
    let archive = base64::engine::general_purpose::STANDARD
        .decode(b.archive.trim())
        .map_err(|_| am_host::HostError::Refused("archive is not base64".into()))?;
    let node = st.node.clone();
    let address = tokio::task::spawn_blocking(move || {
        node.keep_archive(&archive, &b.password, b.card.as_deref(), only.as_deref())
    })
    .await
    .map_err(|e| am_host::HostError::Refused(format!("archive task: {e}")))??;
    Ok(Json(json!({ "address": address })))
}

/// The caller keeps (or replaces) the copy of their own archive at this node.
pub async fn keep_own_archive(
    State(st): State<AppState>,
    h: HeaderMap,
    Json(b): Json<KeepBody>,
) -> R {
    let p = principal(&st, &h)?;
    let id = p
        .person
        .map(|x| x.identity_id)
        .ok_or(am_host::HostError::Unauthorized)?;
    keep(&st, b, Some(id)).await
}

/// An admin keeps a person's archive at this node for them (the person types their
/// password), so they can sign in here by name.
pub async fn keep_archive_for(
    State(st): State<AppState>,
    h: HeaderMap,
    Json(b): Json<KeepBody>,
) -> R {
    let by = admin(&st, &h)?;
    let r = keep(&st, b, None).await?;
    tracing::info!(admin = %by.name, "archive kept for a person");
    Ok(r)
}

/// Body of `POST /persons/me/archive/download`.
#[derive(Deserialize)]
pub struct DownloadBody {
    password: String,
    #[serde(default)]
    card: Option<String>,
}

/// The caller downloads the archive this node keeps for them, still sealed under their
/// password (checked first).
pub async fn download_own_archive(
    State(st): State<AppState>,
    h: HeaderMap,
    Json(b): Json<DownloadBody>,
) -> R {
    use base64::Engine as _;
    let p = principal(&st, &h)?;
    let node = st.node.clone();
    let (file_name, bytes) =
        tokio::task::spawn_blocking(move || node.kept_archive(&p, &b.password, b.card.as_deref()))
            .await
            .map_err(|e| am_host::HostError::Refused(format!("archive task: {e}")))??;
    Ok(Json(json!({
        "file_name": file_name,
        "archive": base64::engine::general_purpose::STANDARD.encode(&bytes),
    })))
}

/// Body of `POST /persons/recover`.
#[derive(Deserialize)]
pub struct RecoverBody {
    /// The recovery card's code.
    code: String,
    /// Their address or handle, if this node may not know them.
    #[serde(default)]
    address: Option<String>,
    /// The new archive's password.
    password: String,
    #[serde(default = "yes")]
    list_in_directory: bool,
    #[serde(default = "yes")]
    keep: bool,
}

/// Rebuild a lost archive from the recovery card. Needs no token: the card is the
/// credential. Returns the new archive file (base64) and the address.
pub async fn recover_person(State(st): State<AppState>, Json(b): Json<RecoverBody>) -> R {
    use base64::Engine as _;
    let node = st.node.clone();
    let r = tokio::task::spawn_blocking(move || {
        node.recover_person(&am_host::Recovery {
            code: &b.code,
            address: b.address.as_deref(),
            password: &b.password,
            list_in_directory: b.list_in_directory,
            keep: b.keep,
        })
    })
    .await
    .map_err(|e| am_host::HostError::Refused(format!("recover task: {e}")))??;
    let handle = r.address.split('@').next().unwrap_or_default().to_string();
    Ok(Json(json!({
        "address": r.address,
        "fingerprint": r.fingerprint,
        "identity_id": r.identity_id,
        "version": r.version,
        "file_name": format!("{handle}.aegis"),
        "archive": base64::engine::general_purpose::STANDARD.encode(&r.archive),
    })))
}

/// Body of `POST /persons/me/password`.
#[derive(Deserialize)]
pub struct PasswordChange {
    old: String,
    new: String,
    /// Recovery card code, if the archive needs it.
    #[serde(default)]
    card: Option<String>,
}

/// The caller changes the password of the archive this node keeps for them, and gets
/// it back sealed under the new password (base64), to replace the file they carry.
pub async fn change_password(
    State(st): State<AppState>,
    h: HeaderMap,
    Json(b): Json<PasswordChange>,
) -> R {
    use base64::Engine as _;
    let p = principal(&st, &h)?;
    let node = st.node.clone();
    let (file_name, bytes) = tokio::task::spawn_blocking(move || {
        node.change_password(&p, &b.old, &b.new, b.card.as_deref())
    })
    .await
    .map_err(|e| am_host::HostError::Refused(format!("password task: {e}")))??;
    Ok(Json(json!({
        "file_name": file_name,
        "archive": base64::engine::general_purpose::STANDARD.encode(&bytes),
    })))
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
    /// The archive file, base64; or leave it out and give `name`.
    #[serde(default)]
    archive: Option<String>,
    /// Who signs in, when the node keeps their archive: `admin`, a handle or an address.
    #[serde(default)]
    name: Option<String>,
    /// A boarding pass, as scanned (`AMPASS:…`), instead of an archive or a name.
    #[serde(default)]
    pass: Option<String>,
    password: String,
    /// Recovery card code, if the archive needs it.
    #[serde(default)]
    card: Option<String>,
    /// The person's choice to be listed in this node's directory. Ticked unless they
    /// untick it.
    #[serde(default = "yes")]
    list_in_directory: bool,
    /// Keep the archive at this node for signing in by name later. Ticked unless the
    /// person unticks it.
    #[serde(default = "yes")]
    keep: bool,
}

fn yes() -> bool {
    true
}

/// Sign a person in, by name and password from the archive this node keeps, from their
/// archive file, or with a boarding pass and its password. A pass scanned into the name
/// field counts as a pass. Needs no token: these are the credentials. Returns the
/// principal and the session token.
pub async fn person_sign_in(
    State(st): State<AppState>,
    Json(b): Json<SignInBody>,
) -> R<am_host::SignedIn> {
    use base64::Engine as _;
    let archive = b
        .archive
        .as_deref()
        .map(|a| {
            base64::engine::general_purpose::STANDARD
                .decode(a.trim())
                .map_err(|_| am_host::HostError::Refused("archive is not base64".into()))
        })
        .transpose()?;
    let node = st.node.clone();
    let pass = b.pass.clone().or_else(|| {
        b.name
            .as_deref()
            .filter(|n| am_host::am_identity::pass::Pass::is_pass_text(n))
            .map(str::to_string)
    });
    let signed = tokio::task::spawn_blocking(move || match (&pass, &archive, &b.name) {
        (Some(pass), _, _) => node.sign_in_pass(pass, &b.password),
        (None, Some(archive), _) => node.sign_in(&am_host::SignIn {
            archive,
            password: b.password.as_bytes(),
            card: b.card.as_deref(),
            list_in_directory: b.list_in_directory,
            keep: b.keep,
        }),
        (None, None, Some(name)) => node.sign_in_name(name, &b.password, b.card.as_deref()),
        (None, None, None) => Err(am_host::HostError::Refused(
            "give your name, your archive file or your boarding pass".into(),
        )),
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
    let p = principal(&st, &h)?;
    let address = p
        .person
        .as_ref()
        .map_or_else(|| doc.handle().address(), |x| x.address.clone());
    let identity_id = am_host::util::hex(&doc.identity_id().0);
    let node_admin = p.name == am_host::vault::ADMIN_NAME;
    Ok(Json(json!({
        "address": address,
        "handle": p.name,
        "node_admin": node_admin,
        "kept": st.node.people().iter().any(|x| x.identity_id == identity_id && x.kept),
        "identity_id": identity_id,
        "fingerprint": am_host::am_identity::fingerprint(&doc.identity_id()),
        "listed": st.node.directory().is_listed(&identity_id),
        "callsign": st.node.person_callsign(&identity_id),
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
        .set_own_listing(bearer(&h).unwrap_or_default(), &person, b.listed)?;
    Ok(Json(json!({ "listed": b.listed })))
}

#[derive(Deserialize)]
pub struct CallsignBody {
    /// Blank or absent takes it back.
    #[serde(default)]
    callsign: Option<String>,
}

/// The caller declares their own amateur callsign, which labels their messages and, if
/// they are the station's operator, goes on air.
pub async fn person_callsign(
    State(st): State<AppState>,
    h: HeaderMap,
    Json(b): Json<CallsignBody>,
) -> R {
    let person = principal(&st, &h)?.person.ok_or_else(|| {
        am_host::HostError::Refused("only a signed-in person has a callsign".into())
    })?;
    let call = b.callsign.as_deref().filter(|c| !c.trim().is_empty());
    let call = st.node.set_person_callsign(&person.identity_id, call)?;
    Ok(Json(json!({ "callsign": call })))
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
    /// Keep the archive here, so they can sign in here by name and password.
    #[serde(default = "yes")]
    keep: bool,
}

/// Create a person identity at the desk (admin only). Returns the archive file (base64)
/// to hand to the person, their address with a QR code, and the recovery code.
pub async fn create_person(
    State(st): State<AppState>,
    h: HeaderMap,
    Json(b): Json<NewPersonBody>,
) -> R {
    admin(&st, &h)?;
    let node = st.node.clone();
    let p = tokio::task::spawn_blocking(move || {
        node.create_person(&am_host::NewPerson {
            full_name: &b.full_name,
            name: &b.name,
            password: &b.password,
            card_factor: b.card_factor,
            list_in_directory: b.list_in_directory,
            keep: b.keep,
        })
    })
    .await
    .map_err(|e| am_host::HostError::Refused(format!("create task: {e}")))??;
    let mut r = created_json(&p)?;
    r["card_factor"] = b.card_factor.into();
    r["listed"] = b.list_in_directory.into();
    Ok(Json(r))
}

/// What to hand a person just created.
fn created_json(p: &am_host::CreatedPerson) -> Result<serde_json::Value, am_host::HostError> {
    use base64::Engine as _;
    let handle = p.address.split('@').next().unwrap_or_default();
    Ok(json!({
        "address": p.address,
        "fingerprint": p.fingerprint,
        "identity_id": p.identity_id,
        "recovery_code": p.recovery_code,
        "address_qr": am_host::qr::encode(&p.address)?,
        "file_name": format!("{handle}.aegis"),
        "archive": base64::engine::general_purpose::STANDARD.encode(&p.archive),
    }))
}

/// Whether this is a new node that nobody has set up yet, and its name so far. Needs no
/// token: nobody can sign in yet.
pub async fn setup(State(st): State<AppState>) -> R {
    let pending = st.node.setup_pending();
    Ok(Json(json!({
        "pending": pending,
        "node_name": pending.then(|| st.node.config().node.name),
    })))
}

#[derive(Deserialize)]
pub struct SetUpBody {
    /// The one-time code from `am-node open`.
    code: String,
    node_name: String,
    #[serde(default)]
    full_name: String,
    /// The handle's name part.
    name: String,
    password: String,
    #[serde(default = "yes")]
    list_in_directory: bool,
}

/// Set a new node up: name it and make its owner, with admin rights. The code is the
/// credential. Returns their session token and what [`create_person`] returns.
pub async fn set_up(State(st): State<AppState>, Json(b): Json<SetUpBody>) -> R {
    let node = st.node.clone();
    let (p, signed) = tokio::task::spawn_blocking(move || {
        node.set_up(&am_host::FirstPerson {
            code: &b.code,
            node_name: &b.node_name,
            person: am_host::NewPerson {
                full_name: &b.full_name,
                name: &b.name,
                password: &b.password,
                card_factor: false,
                list_in_directory: b.list_in_directory,
                keep: true,
            },
        })
    })
    .await
    .map_err(|e| am_host::HostError::Refused(format!("setup task: {e}")))??;
    let mut r = created_json(&p)?;
    r["token"] = signed.token.into();
    Ok(Json(r))
}

/// What a mail client on this computer needs to read and send the caller's messages.
pub async fn mail(State(st): State<AppState>, h: HeaderMap) -> R {
    let p = principal(&st, &h)?;
    let m = st.node.config().mail;
    Ok(Json(json!({
        "enabled": m.enabled,
        "user": p.name,
        "address": p.person.map(|x| x.address),
        "imap": { "host": m.imap_listen.ip().to_string(), "port": m.imap_listen.port() },
        "smtp": { "host": m.smtp_listen.ip().to_string(), "port": m.smtp_listen.port() },
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adif_takes_two_way_amateur_contacts_with_callsign_and_frequency() {
        let log = json!({
            "radio_links": [
                {"id": "tnc/air", "carrier": "amateur", "frequency_hz": 433_775_000u64},
                {"id": "lora/air", "carrier": "licence-free", "frequency_hz": 869_525_000u64},
                {"id": "tnc2/air", "carrier": "amateur", "frequency_hz": null},
            ],
            "stations": [
                {"status": "two-way", "callsign": "EA4ABC-3", "last_link": "tnc/air",
                 "first_ms": 1_766_000_000_000u64, "last_heard_ms": 1_766_000_600_000u64,
                 "snr_db": 7.6},
                {"status": "heard", "callsign": "EA4HRD", "last_link": "tnc/air",
                 "first_ms": 1u64},
                {"status": "confirmed", "callsign": null, "last_link": "tnc/air",
                 "first_ms": 1u64},
                {"status": "confirmed", "callsign": "EA4LOR", "last_link": "lora/air",
                 "first_ms": 1u64},
                {"status": "confirmed", "callsign": "EA4NOF", "last_link": "tnc2/air",
                 "first_ms": 1u64},
            ],
        });
        let c = adif_contacts(&log, "EA4ME");
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].call, "EA4ABC-3");
        assert_eq!(c[0].station_call, "EA4ME");
        assert_eq!(c[0].freq_hz, 433_775_000);
        assert_eq!(c[0].start_unix, 1_766_000_000);
        assert_eq!(c[0].end_unix, Some(1_766_000_600));
        assert_eq!(c[0].rst_rcvd.as_deref(), Some("8"));
        let text = am_rig::adif::log("AegisMANET", "0", &c);
        assert!(text.contains("<BAND:4>70cm"));
        assert!(text.contains("<MODE:3>PKT"));
    }
}
