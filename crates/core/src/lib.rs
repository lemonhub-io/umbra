pub mod mux;
pub mod proto;
pub mod tcp;
pub mod tls;

/// Initialize logging and the rustls provider for an Umbra executable.
pub fn init() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "umbra=info".into()),
        )
        .init();
    tls::install_provider();
}
