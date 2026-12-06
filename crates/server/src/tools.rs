use anyhow::Result;
use base64::Engine;
use clap::Subcommand;
use rand::RngCore;
use std::path::PathBuf;

#[derive(Subcommand)]
pub enum Tools {
    /// Print a random passphrase for use in `users`/`password` fields.
    Genkey,
    /// Generate a self-signed certificate for testing or bootstrap.
    Gencert {
        /// Common name / SAN for the cert (e.g. your domain).
        #[arg(long, default_value = "localhost")]
        cn: String,
        /// Output cert path.
        #[arg(long, default_value = "cert.pem")]
        cert: PathBuf,
        /// Output key path.
        #[arg(long, default_value = "key.pem")]
        key: PathBuf,
    },
}

impl Tools {
    pub fn run(self) -> Result<()> {
        match self {
            Self::Genkey => {
                let mut key = [0u8; 32];
                rand::thread_rng().fill_bytes(&mut key);
                println!("{}", base64::engine::general_purpose::STANDARD.encode(key));
            }
            Self::Gencert { cn, cert, key } => {
                let pin = crate::tls::generate_self_signed(&cn, &cert, &key)?;
                println!("cert: {}", cert.display());
                println!("key:  {}", key.display());
                println!("pinned_cert_sha256 = \"{}\"", hex::encode(pin));
            }
        }
        Ok(())
    }
}
