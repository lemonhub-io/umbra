use anyhow::Result;
use clap::Parser;
use std::path::PathBuf;
use umbra_client::ClientConfig;

#[derive(Parser)]
#[command(version, about = "Umbra local SOCKS5 and HTTP proxy")]
struct Cli {
    #[arg(short, long, default_value = "client.toml")]
    config: PathBuf,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    umbra_core::init();
    umbra_client::run(ClientConfig::load(&cli.config)?).await
}
