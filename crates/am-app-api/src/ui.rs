//! The management web UI: one static page that talks to the REST API with the
//! operator's token. No build step, no external assets.

use axum::http::header;
use axum::response::IntoResponse;

const PAGE: &str = include_str!("../ui/index.html");
const SCRIPT: &str = include_str!("../ui/app.js");
/// World land outline and country borders for the gateway map: Natural Earth 1:50m
/// (public domain, <https://www.naturalearthdata.com>), simplified to about 2 km and
/// delta-encoded by `tools/world-outline/pack.py`. Bundled so that the map needs no map
/// service.
const WORLD: &str = include_str!("../ui/world.json");

pub async fn index() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (
                header::CONTENT_SECURITY_POLICY,
                "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; connect-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'",
            ),
            (header::CACHE_CONTROL, "no-store"),
        ],
        PAGE,
    )
}

pub async fn script() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "text/javascript; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        SCRIPT,
    )
}

pub async fn world() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::CACHE_CONTROL, "public, max-age=86400"),
        ],
        WORLD,
    )
}
