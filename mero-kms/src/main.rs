//! mero-kms: Key management service for merod nodes running in a TEE.
//!
//! This service validates TDX attestations from merod nodes and releases deterministic
//! storage encryption keys based on peer ID. It runs as a cluster of plain TDX VMs; keys
//! derive from a cluster root that exists only in the replicas' memory (see `backend` and
//! `cluster`), and challenges are stateless so any replica can serve any request (see
//! `stateless_challenge`).

mod backend;
mod cluster;
mod config;
mod counters;
mod handlers;
mod heartbeat;
mod measurement;
mod peers;
mod policy;
mod sealed;
mod stateless_challenge;
mod util;

#[cfg(test)]
mod quote_fixture_tests;
#[cfg(test)]
mod test_util;

use std::sync::Arc;
use std::time::Duration;

use axum::http::{HeaderValue, Method};
use eyre::Result as EyreResult;
use tower_http::cors::{AllowOrigin, Any, CorsLayer};
use tower_http::trace::TraceLayer;
use tracing::warn;
use tracing_subscriber::EnvFilter;

use crate::backend::{Root, TdxBackend};
use crate::config::log_startup_config;
use crate::counters::Counters;
use crate::handlers::create_router_with;
use crate::heartbeat::{RequestCounter, HEARTBEAT_INTERVAL};
use crate::peers::Peers;

pub use crate::config::Config;
pub use crate::measurement::HexMeasurement;
pub use crate::policy::AttestationPolicy;

const DEFAULT_LOG_FILTER: &str = "info";

#[tokio::main]
async fn main() -> eyre::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new(DEFAULT_LOG_FILTER)),
        )
        .with_target(true)
        .with_level(true)
        // stdout is the journal, which vector ships to VictoriaLogs: colour
        // codes there are noise in every line and split the text queries match.
        .with_ansi(false)
        .init();

    let config = Config::from_env()?;

    log_startup_config(&config);

    #[cfg(feature = "mock-attestation")]
    let mock = config.accept_mock_attestation;
    #[cfg(not(feature = "mock-attestation"))]
    let mock = false;
    if mock {
        warn!(
            "WARNING: Mock attestation acceptance is enabled. This should NEVER be used in production!"
        );
    }

    let backend = Arc::new(
        TdxBackend::new(
            #[cfg(feature = "mock-attestation")]
            mock,
        )
        .await?,
    );
    let peers = Peers::new(config.cluster_peers.clone());
    let counters = Arc::new(Counters::new(config.replicas, peers.clone()));
    let retry = Duration::from_secs(config.join_retry_secs);
    drop(tokio::spawn(counters::watch_reads(
        Arc::clone(&counters),
        Arc::clone(&backend),
        retry,
    )));
    if config.kms_bootstrap {
        backend
            .set_root(Root::generate())
            .map_err(|e| eyre::eyre!("{e}"))?;
        counters.bootstrap();
        tracing::info!("Generated a new cluster root; this replica bootstraps the cluster");
    } else {
        let (backend, counters) = (Arc::clone(&backend), Arc::clone(&counters));
        let policy = config.attestation_policy.clone();
        // The root first, then the counters: a joiner holds no counter until
        // it has merged a majority's, and answers counter requests with 503.
        drop(tokio::spawn(async move {
            let replicas = counters.replicas();
            cluster::join_until_ready(Arc::clone(&backend), policy, peers, replicas, retry).await;
            counters::sync_until_ready(counters, backend, retry).await;
        }));
    }

    let requests = Arc::new(RequestCounter::default());
    let counted = Arc::clone(&requests);
    let base_app = create_router_with(config.clone(), backend, counters)
        .layer(TraceLayer::new_for_http())
        .layer(axum::middleware::from_fn(move |request, next| {
            heartbeat::count_requests(Arc::clone(&counted), request, next)
        }));
    let app = build_cors_layer(&config.cors_allowed_origins, base_app)?;

    // An idle KMS logs nothing else; this keeps the journal (and TeeVmLogsSilent) honest.
    drop(tokio::spawn(heartbeat::run(HEARTBEAT_INTERVAL, requests)));

    let listener = tokio::net::TcpListener::bind(config.listen_addr).await?;
    tracing::info!("Server listening on {}", config.listen_addr);
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

fn build_cors_layer<S>(origins: &[String], app: axum::Router<S>) -> EyreResult<axum::Router<S>>
where
    S: Clone + Send + Sync + 'static,
{
    if origins.is_empty() {
        tracing::info!("CORS disabled (CORS_ALLOWED_ORIGINS not set)");
        return Ok(app);
    }
    let header_values: Vec<HeaderValue> = origins
        .iter()
        .map(|origin| {
            HeaderValue::from_str(origin)
                .map_err(|e| eyre::eyre!("Invalid CORS origin '{}': {}", origin, e))
        })
        .collect::<EyreResult<_>>()?;
    Ok(app.layer(
        CorsLayer::new()
            .allow_origin(AllowOrigin::list(header_values))
            .allow_methods([Method::GET, Method::POST])
            .allow_headers(Any),
    ))
}

async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("failed to install Ctrl+C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("failed to install SIGTERM handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => tracing::info!("Received Ctrl+C, shutting down gracefully"),
        () = terminate => tracing::info!("Received SIGTERM, shutting down gracefully"),
    }
}
