#![forbid(unsafe_code)]

//! Entry point for the `studge-relay` binary.
//!
//! All application code lives in the library target (`src/lib.rs`). This file
//! only handles startup: loading config, opening the database, running the
//! background sweeper, and binding the socket.

use std::net::SocketAddr;
use std::path::PathBuf;
use studge_core::crypto::signing::Timestamp;
use studge_relay::{app, RelayConfig, RelayState, RelayStore};

fn config_path(args: &[String]) -> Option<PathBuf> {
    if let Some(path) = args.get(1) {
        return Some(PathBuf::from(path));
    }
    std::env::var("STUDGE_RELAY_CONFIG").ok().map(PathBuf::from)
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let config = match RelayConfig::load(config_path(&args).as_deref()) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("studge-relay: {error}");
            return std::process::ExitCode::FAILURE;
        }
    };

    let env_filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    if config.log_json {
        let _ = tracing_subscriber::fmt()
            .json()
            .with_env_filter(env_filter)
            .try_init();
    } else {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(env_filter)
            .try_init();
    }

    let store = match RelayStore::open(&config.database_path).await {
        Ok(store) => store,
        Err(_) => {
            eprintln!("studge-relay: the database could not be opened");
            return std::process::ExitCode::FAILURE;
        }
    };
    let setup = match RelayState::load_or_create_setup(&config.server_setup_path).await {
        Ok(setup) => setup,
        Err(_) => {
            eprintln!("studge-relay: the OPAQUE server-setup key could not be loaded");
            return std::process::ExitCode::FAILURE;
        }
    };
    // Phase 11 (D-1105): the KT log key comes from a file path in the config and
    // is never created automatically — a missing file means the relay must
    // not start, because a freshly minted key would invalidate every pinned
    // STH clients hold.
    let kt_log_key = match RelayState::load_kt_log_key(&config.kt_log_key_path) {
        Ok(key) => key,
        Err(_) => {
            eprintln!(
                "studge-relay: the KT log key file is missing or invalid: {}",
                config.kt_log_key_path.display()
            );
            return std::process::ExitCode::FAILURE;
        }
    };
    let state = RelayState::new_with_kt_log_key(config.clone(), store, setup, kt_log_key);

    // Background sweeper: expired sessions and old tombstones, every 10 minutes.
    let sweeper_state = state.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(600));
        loop {
            interval.tick().await;
            let now = match Timestamp::now() {
                Ok(now) => now,
                Err(_) => continue,
            };
            let cutoff = match Timestamp::from_unix_seconds(now.unix_seconds() - 24 * 3600) {
                Ok(cutoff) => cutoff,
                Err(_) => continue,
            };
            // Half-finished OPAQUE logins expire after the configured TTL (R-0609).
            let login_cutoff = match Timestamp::from_unix_seconds(
                now.unix_seconds()
                    - i64::try_from(sweeper_state.config().login_state_ttl_seconds).unwrap_or(900),
            ) {
                Ok(cutoff) => cutoff,
                Err(_) => continue,
            };
            let _ = sweeper_state
                .store()
                .delete_expired_sessions(now.as_str())
                .await;
            let _ = sweeper_state
                .store()
                .purge_tombstones_before(cutoff.as_str())
                .await;
            let _ = sweeper_state
                .store()
                .purge_login_states_before(login_cutoff.as_str())
                .await;
            // Phase 12: expire old recovery requests and drop finished rows
            // (the audit cap below still never evicts active rate limits, R-0603).
            let _ = sweeper_state
                .store()
                .purge_expired_recovery_requests(now.as_str())
                .await;
            // Table-wide audit housekeeping (R-0603): sweep expired windows
            // and cap the table — off the request path. The cap only ever
            // deletes expired windows, so it cannot reset active limits.
            let audit_cutoff = match Timestamp::from_unix_seconds(now.unix_seconds() - 86_400) {
                Ok(cutoff) => cutoff,
                Err(_) => continue,
            };
            let _ = sweeper_state
                .store()
                .purge_expired_counters(audit_cutoff.as_str())
                .await;
            let _ = sweeper_state
                .store()
                .cap_audit_table(studge_relay::AUDIT_TABLE_CAP, audit_cutoff.as_str())
                .await;
        }
    });

    let address: SocketAddr = config.listen;
    let router = app(state);
    let listener = match tokio::net::TcpListener::bind(address).await {
        Ok(listener) => listener,
        Err(_) => {
            tracing::error!("listener could not bind");
            return std::process::ExitCode::FAILURE;
        }
    };
    tracing::info!(%address, "studge-relay listening");

    // The per-IP rate limits read the TCP peer, so it must be attached here.
    let service = router.into_make_service_with_connect_info::<SocketAddr>();
    if axum::serve(listener, service)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .is_err()
    {
        return std::process::ExitCode::FAILURE;
    }
    std::process::ExitCode::SUCCESS
}

async fn shutdown_signal() {
    // Docker and systemd stop a service with SIGTERM, not Ctrl+C.
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
            tracing::info!("shutting down");
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
    tracing::info!("shutting down");
}
