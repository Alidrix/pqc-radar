//! Console web et API. Tout accès aux données demande un jeton ; la page elle-même n'en contient
//! aucune.

use crate::assess::{advise, summary};
use crate::inventory::Inventory;
use crate::model::{clean_token, now, Observation};
use crate::probe::{self, Allow};
use crate::{cbom, report, same_secret};
use anyhow::{Context, Result};
use axum::extract::{DefaultBodyLimit, Query, Request, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard};

pub struct App {
    pub inventory: Mutex<Inventory>,
    /// Jeton de la console (lecture et sonde).
    pub token: String,
    /// Jeton des capteurs distants (dépôt d'observations seulement).
    pub sensor_token: Option<String>,
    pub allow: Allow,
    pub demo: bool,
    pub source: Mutex<String>,
}

impl App {
    pub fn inventory(&self) -> MutexGuard<'_, Inventory> {
        self.inventory.lock().unwrap_or_else(|e| e.into_inner())
    }
    pub fn source(&self) -> MutexGuard<'_, String> {
        self.source.lock().unwrap_or_else(|e| e.into_inner())
    }
}

type Shared = Arc<App>;

const INDEX: &str = include_str!("../web/index.html");
const SCRIPT: &str = include_str!("../web/app.js");
const STYLE: &str = include_str!("../web/app.css");
const ICON: &str = include_str!("../web/icon.svg");

fn bearer(request: &Request) -> Option<&str> {
    request
        .headers()
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
}

async fn require_console(State(app): State<Shared>, request: Request, next: Next) -> Response {
    if bearer(&request).is_some_and(|t| same_secret(t, &app.token)) {
        next.run(request).await
    } else {
        (StatusCode::UNAUTHORIZED, "jeton requis").into_response()
    }
}

async fn require_sensor(State(app): State<Shared>, request: Request, next: Next) -> Response {
    let ok = match (&app.sensor_token, bearer(&request)) {
        (Some(expected), Some(given)) => same_secret(given, expected),
        _ => false,
    };
    if ok {
        next.run(request).await
    } else {
        (StatusCode::UNAUTHORIZED, "jeton de capteur requis").into_response()
    }
}

async fn headers(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let h = response.headers_mut();
    for (name, value) in [
        (header::CONTENT_SECURITY_POLICY, "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::REFERRER_POLICY, "no-referrer"),
        (header::CACHE_CONTROL, "no-store"),
    ] {
        h.insert(name, HeaderValue::from_static(value));
    }
    response
}

fn asset(content_type: &'static str, body: &'static str) -> Response {
    ([(header::CONTENT_TYPE, content_type)], body).into_response()
}

#[derive(Deserialize)]
struct After {
    #[serde(default)]
    after: u64,
}

async fn state(State(app): State<Shared>, Query(q): Query<After>) -> Response {
    let (services, events, observations, dropped, one_sided) = {
        let inv = app.inventory();
        (
            inv.services(),
            inv.events_after(q.after),
            inv.observations,
            inv.dropped,
            inv.one_sided,
        )
    };
    let total = summary(&services);
    // La console affiche au plus 500 services ; les rapports les contiennent tous.
    let listed: Vec<_> = services
        .iter()
        .take(500)
        .map(|s| {
            let mut v = serde_json::to_value(s).unwrap_or_default();
            if let Some(o) = v.as_object_mut() {
                o.remove("recent");
                o.remove("was_safe");
                o.remove("degraded");
                o.insert(
                    "advice".into(),
                    json!(advise(s.protocol, s.verdict, s.blocker)),
                );
            }
            v
        })
        .collect();
    Json(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "demo": app.demo,
        "source": app.source().clone(),
        "now": now(),
        "observations": observations,
        "dropped": dropped,
        "one_sided": one_sided,
        "summary": total,
        "services": listed,
        "events": events,
    }))
    .into_response()
}

fn download(content_type: &'static str, name: &str, body: String) -> Response {
    (
        [
            (header::CONTENT_TYPE, content_type.to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{name}\""),
            ),
        ],
        body,
    )
        .into_response()
}

async fn report_direction(State(app): State<Shared>) -> Response {
    let services = app.inventory().services();
    download(
        "text/html; charset=utf-8",
        "pqc-radar-direction.html",
        report::direction(&services, now()),
    )
}

async fn report_technical(State(app): State<Shared>) -> Response {
    let services = app.inventory().services();
    download(
        "text/html; charset=utf-8",
        "pqc-radar-technique.html",
        report::technical(&services, now()),
    )
}

async fn export_cbom(State(app): State<Shared>) -> Response {
    let services = app.inventory().services();
    download(
        "application/vnd.cyclonedx+json",
        "pqc-radar.cbom.json",
        cbom::cyclonedx(&services, now()).to_string(),
    )
}

#[derive(Deserialize)]
struct ProbeRequest {
    target: String,
    #[serde(default)]
    ssh: bool,
}

async fn run_probe(State(app): State<Shared>, Json(request): Json<ProbeRequest>) -> Response {
    let allow = app.allow.clone();
    let result = tokio::task::spawn_blocking(move || {
        let (host, port) =
            probe::split_target(&request.target, if request.ssh { 22 } else { 443 })?;
        if request.ssh {
            probe::ssh(&host, port, &allow)
        } else {
            probe::tls(&host, port, &allow)
        }
    })
    .await;
    match result {
        Ok(Ok(p)) => {
            // Les sondes rejoignent l'inventaire, sauf en démonstration pour ne pas mélanger.
            if !app.demo {
                app.inventory().add(p.observation.clone());
            }
            Json(p).into_response()
        }
        Ok(Err(e)) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": format!("{e:#}") })),
        )
            .into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

/// Une observation reçue d'un capteur distant est revérifiée comme toute donnée externe.
fn sanitize(mut o: Observation) -> Observation {
    let clean = |v: Option<String>, max| v.and_then(|s| clean_token(s.as_bytes(), max));
    o.name = clean(o.name, 260);
    o.version = clean(o.version.map(|v| v.replace(' ', "-")), 16);
    o.kex = clean(o.kex, 64);
    o.cipher = clean(o.cipher, 64);
    o.ts = o.ts.min(now() + 300);
    o
}

async fn ingest(State(app): State<Shared>, Json(batch): Json<Vec<Observation>>) -> Response {
    // Jamais de mélange entre données fictives et données réelles.
    if app.demo {
        return (StatusCode::CONFLICT, "console en démonstration").into_response();
    }
    let mut inv = app.inventory();
    let n = batch.len();
    batch
        .into_iter()
        .take(5_000)
        .for_each(|o| inv.add(sanitize(o)));
    Json(json!({ "accepted": n.min(5_000) })).into_response()
}

pub fn router(app: Shared) -> Router {
    let console = Router::new()
        .route("/api/state", get(state))
        .route("/api/report/direction", get(report_direction))
        .route("/api/report/technique", get(report_technical))
        .route("/api/cbom", get(export_cbom))
        .route("/api/probe", post(run_probe))
        .route_layer(middleware::from_fn_with_state(app.clone(), require_console));
    let sensors = Router::new()
        .route("/api/ingest", post(ingest))
        .layer(DefaultBodyLimit::max(4 << 20))
        .route_layer(middleware::from_fn_with_state(app.clone(), require_sensor));
    Router::new()
        .route(
            "/",
            get(|| async { asset("text/html; charset=utf-8", INDEX) }),
        )
        .route(
            "/app.js",
            get(|| async { asset("text/javascript; charset=utf-8", SCRIPT) }),
        )
        .route(
            "/app.css",
            get(|| async { asset("text/css; charset=utf-8", STYLE) }),
        )
        .route("/icon.svg", get(|| async { asset("image/svg+xml", ICON) }))
        .route("/api/health", get(|| async { "ok" }))
        .merge(console)
        .merge(sensors)
        .layer(middleware::from_fn(headers))
        .with_state(app)
}

pub async fn serve(
    app: Shared,
    listen: SocketAddr,
    tls: Option<Arc<rustls::ServerConfig>>,
) -> Result<()> {
    let service = router(app).into_make_service();
    match tls {
        Some(config) => crate::close_idle(axum_server::bind_rustls(
            listen,
            axum_server::tls_rustls::RustlsConfig::from_config(config),
        ))
        .serve(service)
        .await
        .with_context(|| format!("écoute sur {listen}")),
        None => crate::close_idle(axum_server::bind(listen))
            .serve(service)
            .await
            .with_context(|| format!("écoute sur {listen}")),
    }
}
