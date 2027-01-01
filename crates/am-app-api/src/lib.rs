//! # am-app-api
//!
//! The daemon's HTTP face: a REST API with Server-Sent Events for push, and the web
//! management UI at `/`. See docs/design/host-radio-drivers.md, "How desktop apps reach
//! the mesh".
//!
//! - Every call needs `Authorization: Bearer <token>`, the session token a person gets
//!   from `POST /persons/sign-in` (by name and password, or with their archive file).
//!   Changes to drivers, profiles, components, the operator and people need a person
//!   with admin rights on this node. Only signing in, recovering an archive and setting a
//!   new node up (`/setup`, with a one-time code) need none. Tokens are not cookies, so a web page on another
//!   origin cannot ride on them (no CSRF).
//! - On a loopback address the `Host` header must name the loopback host, which stops
//!   DNS-rebinding pages from reaching the daemon.
//! - Message bodies come from the mesh and are untrusted; the UI only ever inserts them
//!   as text.

#![forbid(unsafe_code)]

mod handlers;
mod metrics;
mod ui;

use std::net::SocketAddr;
use std::sync::Arc;

use am_host::Node;
use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, put};
use axum::{Json, Router};

/// Platform details the API reports but does not own (interfaces, BLE adapter state).
pub type InfoFn = Arc<dyn Fn() -> serde_json::Value + Send + Sync>;

/// Shared state of the HTTP server.
#[derive(Clone)]
pub struct AppState {
    /// The node.
    pub node: Node,
    /// Platform information for `/api/v1/interfaces`.
    pub interfaces: InfoFn,
    listen: SocketAddr,
    allow_remote: bool,
}

impl AppState {
    /// State for a server bound to `listen`.
    #[must_use]
    pub fn new(node: Node, interfaces: InfoFn, listen: SocketAddr, allow_remote: bool) -> Self {
        Self {
            node,
            interfaces,
            listen,
            allow_remote,
        }
    }
}

/// An error response with a JSON body.
#[derive(Debug)]
pub struct ApiError(StatusCode, String);

impl From<am_host::HostError> for ApiError {
    fn from(e: am_host::HostError) -> Self {
        use am_host::HostError as E;
        let code = match &e {
            E::Config(_) => StatusCode::BAD_REQUEST,
            E::NotFound(_) => StatusCode::NOT_FOUND,
            E::Refused(_) => StatusCode::UNPROCESSABLE_ENTITY,
            E::Unauthorized => StatusCode::UNAUTHORIZED,
            E::Unsupported(_) => StatusCode::NOT_IMPLEMENTED,
            E::Conflict(_) => StatusCode::CONFLICT,
            E::Io(_) => StatusCode::INTERNAL_SERVER_ERROR,
        };
        Self(code, e.to_string())
    }
}

fn needs_card(message: &str) -> bool {
    message.ends_with(am_host::CARD_REQUIRED)
}

impl ApiError {
    fn forbidden() -> Self {
        Self(
            StatusCode::FORBIDDEN,
            "admin rights on this node required".into(),
        )
    }
    fn bad(m: impl Into<String>) -> Self {
        Self(StatusCode::BAD_REQUEST, m.into())
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut body = serde_json::json!({ "error": self.1 });
        // Clients show the recovery-code field only when it is needed.
        if needs_card(&self.1) {
            body["needs_card"] = true.into();
        }
        let mut r = (self.0, Json(body)).into_response();
        if self.0 == StatusCode::UNAUTHORIZED {
            r.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                header::HeaderValue::from_static("Bearer"),
            );
        }
        r
    }
}

fn host_allowed(headers: &HeaderMap, st: &AppState) -> bool {
    if st.allow_remote || !st.listen.ip().is_loopback() {
        return true;
    }
    let Some(host) = headers.get(header::HOST).and_then(|h| h.to_str().ok()) else {
        return false;
    };
    let name = host.rsplit_once(':').map_or(host, |(h, p)| {
        if p.chars().all(|c| c.is_ascii_digit()) {
            h
        } else {
            host
        }
    });
    matches!(name, "localhost" | "127.0.0.1" | "[::1]")
}

async fn guard(State(st): State<AppState>, req: Request, next: Next) -> Response {
    if !host_allowed(req.headers(), &st) {
        return (StatusCode::MISDIRECTED_REQUEST, "unexpected Host header").into_response();
    }
    // API answers carry archives, recovery codes and messages: never keep them in a cache.
    let api = req.uri().path().starts_with("/api/");
    let mut r = next.run(req).await;
    let h = r.headers_mut();
    if api {
        h.insert(
            header::CACHE_CONTROL,
            header::HeaderValue::from_static("no-store"),
        );
    }
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        header::HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::X_FRAME_OPTIONS,
        header::HeaderValue::from_static("DENY"),
    );
    h.insert(
        header::REFERRER_POLICY,
        header::HeaderValue::from_static("no-referrer"),
    );
    r
}

/// The router: UI at `/`, API under `/api/v1`.
pub fn router(st: AppState) -> Router {
    use handlers as h;
    let api = Router::new()
        .route("/status", get(h::status))
        .route("/whoami", get(h::whoami))
        .route("/setup", get(h::setup).post(h::set_up))
        .route("/mail", get(h::mail))
        .route("/messages", get(h::list_messages).post(h::submit))
        .route("/messages/{id}", get(h::get_message))
        .route("/forms", get(h::forms))
        .route(
            "/messages/{id}/cancel",
            axum::routing::post(h::cancel_message),
        )
        .route("/router", get(h::router))
        .route("/geo/cell", get(h::geo_cell))
        .route("/radio-log", get(h::radio_log))
        .route("/radio-log/adif", get(h::radio_log_adif))
        .route("/events", get(h::events))
        .route("/links", get(h::links))
        .route("/links/{id}/transmit", put(h::set_link_transmit))
        .route("/links/{id}/flush", axum::routing::post(h::flush_link))
        .route("/links/{id}/ident", axum::routing::post(h::send_ident))
        .route(
            "/links/{id}/calling-channel",
            axum::routing::post(h::calling_channel),
        )
        .route(
            "/radio-silence",
            get(h::radio_controls).put(h::set_radio_silence),
        )
        .route("/metrics", get(h::metrics))
        .route("/interfaces", get(h::interfaces))
        .route("/profiles", get(h::profiles))
        .route("/profiles/{id}", put(h::put_profile))
        .route("/profile", put(h::set_profile))
        .route("/mesh-mode", put(h::set_mesh_mode))
        .route("/operator", get(h::operator).put(h::set_operator))
        .route("/operator/unattended", put(h::set_unattended))
        .route("/operator/third-party", put(h::set_third_party))
        .route("/region", put(h::set_region))
        .route("/frequencies", get(h::frequencies))
        .route("/frequencies/{profile}", put(h::set_frequencies))
        .route("/node/name", put(h::set_name))
        .route("/node/position", put(h::set_position))
        .route("/invitation", get(h::invitation).post(h::join))
        .route(
            "/amateur",
            get(h::amateur_info)
                .put(h::enable_amateur)
                .delete(h::disable_amateur),
        )
        .route("/audio", get(h::audio))
        .route("/audio/inputs", get(h::audio_inputs))
        .route("/audio/{driver}", put(h::set_audio))
        .route("/audio/{driver}/gain", put(h::set_audio_gain))
        .route("/components", get(h::components))
        .route("/components/{which}", put(h::set_component))
        .route("/transmit-check", axum::routing::post(h::transmit_check))
        .route("/drivers", get(h::drivers).post(h::add_driver))
        .route("/drivers/detect", get(h::detect_drivers))
        .route("/drivers/output", get(h::program_output))
        .route("/drivers/{name}/tnc", get(h::tnc_programs))
        .route(
            "/drivers/{name}",
            put(h::replace_driver).delete(h::remove_driver),
        )
        .route("/persons", get(h::persons).post(h::create_person))
        .route(
            "/persons/sign-in",
            axum::routing::post(h::person_sign_in)
                .layer(axum::extract::DefaultBodyLimit::max(64 * 1024 * 1024)),
        )
        .route("/persons/sign-out", axum::routing::post(h::person_sign_out))
        .route("/persons/recover", axum::routing::post(h::recover_person))
        .route(
            "/persons/me/archive/download",
            axum::routing::post(h::download_own_archive),
        )
        .route("/persons/me/identity", get(h::person_identity))
        .route("/persons/me/directory", put(h::person_listing))
        .route("/persons/me/callsign", put(h::person_callsign))
        .route(
            "/persons/me/password",
            axum::routing::post(h::change_password),
        )
        .route(
            "/persons/me/archive",
            axum::routing::post(h::keep_own_archive)
                .layer(axum::extract::DefaultBodyLimit::max(64 * 1024 * 1024)),
        )
        .route(
            "/people/archive",
            axum::routing::post(h::keep_archive_for)
                .layer(axum::extract::DefaultBodyLimit::max(64 * 1024 * 1024)),
        )
        .route("/people", get(h::people))
        .route("/people/{id}", put(h::edit_person).delete(h::forget_person))
        .route("/directory", get(h::directory))
        .route("/directory/entries", get(h::directory_entries))
        .route(
            "/directory/entries/{id}",
            put(h::edit_directory_entry).delete(h::remove_directory_entry),
        )
        .route("/config", get(h::config))
        .route("/config/save", axum::routing::post(h::save_config));
    Router::new()
        .route("/", get(ui::index))
        .route("/app.js", get(ui::script))
        .route("/world.json", get(ui::world))
        .nest("/api/v1", api)
        .layer(middleware::from_fn_with_state(st.clone(), guard))
        .with_state(st)
}

/// Serve until the node shuts down.
///
/// # Errors
/// The address cannot be bound.
pub async fn serve(st: AppState) -> std::io::Result<()> {
    let listener = tokio::net::TcpListener::bind(st.listen).await?;
    tracing::info!(addr = %st.listen, "management UI and REST API listening");
    let node = st.node.clone();
    axum::serve(listener, router(st))
        .with_graceful_shutdown(async move { node.stopped().await })
        .await
}
