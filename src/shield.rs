//! Bouclier : expose en HTTPS post-quantique un service local qui ne parle que HTTP (serveur de LLM
//! local, outil interne). Les échanges sur le réseau ne sont alors ni en clair, ni déchiffrables
//! plus tard par un ordinateur quantique.

use crate::same_secret;
use anyhow::{ensure, Context, Result};
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{header, HeaderName, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::Router;
use hyper_util::client::legacy::{connect::HttpConnector, Client};
use hyper_util::rt::TokioExecutor;
use std::net::SocketAddr;
use std::sync::Arc;

pub struct Shield {
    upstream: String,
    token: Option<String>,
    /// Préfixes de chemins relayés ; vide = tous.
    paths: Vec<String>,
    /// Lire et générer seulement : ni `DELETE`, ni `PUT`, ni `PATCH`.
    no_changes: bool,
    client: Client<HttpConnector, Body>,
}

/// En-têtes propres à une connexion, à ne pas relayer (RFC 9110, section 7.6.1).
/// Routes d'inférence des serveurs de modèles courants (llama.cpp, Ollama, vLLM, LM Studio).
pub const INFERENCE: &[&str] = &[
    "/v1/chat/completions",
    "/v1/completions",
    "/v1/embeddings",
    "/v1/models",
    "/api/chat",
    "/api/generate",
    "/api/embed",
    "/api/tags",
    "/health",
];

/// Comparaison par segments. Les formes qui permettraient de sortir d'un préfixe sont refusées.
fn permitted(paths: &[String], path: &str) -> bool {
    if paths.is_empty() {
        return true;
    }
    if path.contains('%') || path.contains("..") || path.contains("//") || path.contains('\\') {
        return false;
    }
    paths.iter().any(|p| {
        let p = p.trim_end_matches('/');
        path == p
            || path
                .strip_prefix(p)
                .is_some_and(|rest| rest.starts_with('/'))
    })
}

const HOP: [&str; 9] = [
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

impl Shield {
    /// `upstream` : `http://127.0.0.1:11434` par exemple.
    pub fn new(upstream: &str, token: Option<String>) -> Result<Shield> {
        let uri: Uri = upstream.parse().context("adresse du service invalide")?;
        ensure!(
            uri.scheme_str() == Some("http") && uri.authority().is_some() && uri.path() == "/",
            "le service protégé doit être de la forme http://hôte:port"
        );
        Ok(Shield {
            upstream: format!("http://{}", uri.authority().expect("vérifié")),
            token,
            paths: Vec::new(),
            no_changes: false,
            client: Client::builder(TokioExecutor::new()).build_http(),
        })
    }

    /// Ne relaie que ces chemins. Un serveur de LLM expose aussi le téléchargement et la
    /// suppression de modèles : un client qui ne fait que de l'inférence n'en a pas besoin.
    pub fn allow_paths(mut self, paths: Vec<String>) -> Shield {
        self.paths = paths;
        self
    }

    /// Refuse les méthodes qui modifient : certaines API suppriment un modèle par
    /// `DELETE /v1/models/{nom}`, sous un chemin d'inférence autorisé.
    pub fn read_and_generate_only(mut self) -> Shield {
        self.no_changes = true;
        self
    }

    pub fn router(self) -> Router {
        Router::new().fallback(forward).with_state(Arc::new(self))
    }
}

async fn forward(State(shield): State<Arc<Shield>>, mut request: Request) -> Response {
    if let Some(expected) = &shield.token {
        let given = request
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "));
        if !given.is_some_and(|g| same_secret(g, expected)) {
            return (StatusCode::UNAUTHORIZED, "jeton requis").into_response();
        }
        // Le jeton du bouclier ne sort pas vers le service.
        request.headers_mut().remove(header::AUTHORIZATION);
    }
    let changes = !matches!(
        *request.method(),
        Method::GET | Method::HEAD | Method::POST | Method::OPTIONS
    );
    if shield.no_changes && changes {
        return (
            StatusCode::FORBIDDEN,
            "méthode non autorisée par le bouclier",
        )
            .into_response();
    }
    if !permitted(&shield.paths, request.uri().path()) {
        return (StatusCode::FORBIDDEN, "chemin non autorisé par le bouclier").into_response();
    }
    let path = request.uri().path_and_query().map_or("/", |p| p.as_str());
    let Ok(uri) = format!("{}{path}", shield.upstream).parse::<Uri>() else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    *request.uri_mut() = uri;
    *request.version_mut() = axum::http::Version::HTTP_11;
    for name in HOP {
        request.headers_mut().remove(HeaderName::from_static(name));
    }
    // L'en-tête Host est recalculé d'après le service protégé.
    request.headers_mut().remove(header::HOST);
    match shield.client.request(request).await {
        Ok(upstream) => {
            let (mut parts, body) = upstream.into_parts();
            for name in HOP {
                parts.headers.remove(HeaderName::from_static(name));
            }
            // Le corps est relayé au fil de l'eau (réponses en continu des LLM).
            Response::from_parts(parts, Body::new(body))
        }
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            format!("service injoignable : {e}"),
        )
            .into_response(),
    }
}

pub async fn serve(
    shield: Shield,
    listen: SocketAddr,
    tls: Arc<rustls::ServerConfig>,
) -> Result<()> {
    crate::close_idle(axum_server::bind_rustls(
        listen,
        axum_server::tls_rustls::RustlsConfig::from_config(tls),
    ))
    .serve(shield.router().into_make_service())
    .await
    .with_context(|| format!("écoute sur {listen}"))
}
