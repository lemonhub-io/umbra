//! Combined entry point for existing Umbra commands.

#[cfg(test)]
mod itest;

use anyhow::Result;
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use umbra_client::ClientConfig;
use umbra_server::{ServerConfig, Tools};

#[derive(Parser)]
#[command(name = "umbra", version, about = "Umbra anti-censorship proxy")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the Umbra server (TLS front + cover-site fallback).
    Server {
        #[arg(short, long, default_value = "server.toml")]
        config: PathBuf,
    },
    /// Run the local client (mixed SOCKS5 / HTTP-CONNECT listener).
    Client {
        #[arg(short, long, default_value = "client.toml")]
        config: PathBuf,
    },
    #[command(flatten)]
    Tool(Tools),
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    umbra_core::init();
    match cli.cmd {
        Cmd::Server { config } => umbra_server::run(ServerConfig::load(&config)?).await,
        Cmd::Client { config } => umbra_client::run(ClientConfig::load(&config)?).await,
        Cmd::Tool(tool) => tool.run(),
    }
}
