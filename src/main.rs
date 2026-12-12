mod configuration;
#[allow(dead_code)]
mod core;
#[allow(dead_code, unused_imports)]
mod security;

use std::error::Error;
use std::time::Duration;

use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::get;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use tokio::net::TcpListener;
use tokio::signal::unix::Signal;
use tokio::signal::unix::SignalKind;
use tokio::signal::unix::signal;
use tonic::service::Routes;
use tracing_subscriber::EnvFilter;

use crate::configuration::Configuration;

const MAX_DATABASE_CONNECTIONS: u32 = 10;
const DATABASE_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(3);

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    tracing_subscriber::fmt().with_env_filter(EnvFilter::from_default_env()).init();
    let configuration = Configuration::from_environment()?;

    let pool = PgPoolOptions::new()
        .max_connections(MAX_DATABASE_CONNECTIONS)
        .acquire_timeout(DATABASE_ACQUIRE_TIMEOUT)
        .connect(&configuration.database_url)
        .await?;

    let (_reporter, health_service) = tonic_health::server::health_reporter();

    let router = Router::new().route("/health", get(health)).with_state(pool.clone()).merge(Routes::new(health_service).into_axum_router());

    let listener = TcpListener::bind(configuration.address).await?;
    let terminate = signal(SignalKind::terminate())?;
    tracing::info!("Listening on {}", configuration.address);
    axum::serve(listener, router).with_graceful_shutdown(shutdown(terminate)).await?;

    pool.close().await;
    Ok(())
}

async fn health(State(pool): State<PgPool>) -> StatusCode {
    match sqlx::query("SELECT 1").execute(&pool).await {
        Ok(_) => StatusCode::OK,
        Err(_) => StatusCode::SERVICE_UNAVAILABLE,
    }
}

async fn shutdown(mut terminate: Signal) {
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = terminate.recv() => {}
    }
    tracing::info!("Shutting down");
}
