use anyhow::Result;
use clap::Parser;
use std::path::PathBuf;
use umbra_server::{ServerConfig, Tools};

#[derive(Parser)]
#[command(version, about = "Umbra TLS proxy server", args_conflicts_with_subcommands = true)]
struct Cli {
    #[arg(short, long, default_value = "server.toml")]
    config: PathBuf,
    #[command(subcommand)]
    tool: Option<Tools>,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    umbra_core::init();
    match cli.tool {
        Some(tool) => tool.run(),
        None => umbra_server::run(ServerConfig::load(&cli.config)?).await,
    }
}
