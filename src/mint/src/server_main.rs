// Copyright 2023 The Briolette Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use briolette_mint::server::BrioletteMint;
use briolette_proto::briolette::clerk::TrustedEpoch;
use clap::Parser as ClapParser;
use log::*;
use p256::ecdsa::SigningKey;
use p256::pkcs8::EncodePublicKey;
use p256::SecretKey;
use rand_core::OsRng;
use std::path::{Path, PathBuf};
use tokio;

// Provides Mint for ErrMint
use briolette_proto::briolette::mint::mint_server::MintServer;

#[derive(ClapParser, Debug)]
#[command(author, version, about, long_about = None)]
struct Args {
    // Address to listen on
    #[arg(
        short = 'l',
        long,
        value_name = "IP:PORT",
        default_value = "[::1]:50053"
    )]
    listen_address: String,
    // Path to mint public signing key
    #[arg(
        short = 'p',
        long,
        value_name = "FILE",
        default_value = "data/mint/mint.pk"
    )]
    mint_public_key: PathBuf,
    // Path to mint secret signing key
    #[arg(
        short = 's',
        long,
        value_name = "FILE",
        default_value = "data/mint/mint.sk"
    )]
    mint_secret_key: PathBuf,
    // The clerk, whose epoch's trust bundle says which tickets to take.
    #[arg(
        short = 'c',
        long,
        value_name = "URI",
        default_value = "http://[::1]:50052"
    )]
    clerk_uri: String,
    // Path to the clerk's epoch public key, which the clerk writes when it
    // first starts.
    #[arg(
        short = 'E',
        long,
        value_name = "FILE",
        default_value = "data/clerk/epoch.pk"
    )]
    epoch_public_key: PathBuf,
    // TokenMap server URI
    #[arg(
        short = 'm',
        long,
        value_name = "URI",
        default_value = "http://[::1]:50054"
    )]
    tokenmap_uri: String,
}

fn read_or_generate_key(
    secret_key_file: &Path,
    public_key_file: &Path,
    secret_key_out: &mut Vec<u8>,
) -> bool {
    let mut generate = true;
    if let Ok(mut secret_key_in) = std::fs::read(secret_key_file) {
        info!("loaded keys from disk: {}", secret_key_file.display());
        generate = false;
        secret_key_out.append(&mut secret_key_in);
    }
    if generate {
        // Generate a new secret key public key, and group key.
        info!(
            "generating new issuer keypair: {}",
            secret_key_file.display(),
        );
        let secret_key = SecretKey::random(&mut OsRng);
        //let sk = secret_key.to_pkcs8_der().unwrap();
        let signing_key: SigningKey = secret_key.clone().into();
        //secret_key_out.append(&mut sk.clone().as_bytes().to_vec());
        secret_key_out.append(&mut signing_key.to_bytes().to_vec());

        let pk: Vec<u8> = secret_key
            .public_key()
            .to_public_key_der()
            .unwrap()
            .into_vec();
        // Attempt to update the supplied path with the new keys.
        if !secret_key_file.as_os_str().is_empty() {
            briolette_proto::write_secret_file(secret_key_file, secret_key_out).unwrap();
        }
        if !public_key_file.as_os_str().is_empty() {
            std::fs::write(public_key_file, pk.clone()).unwrap();
        }
    }
    return true;
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    stderrlog::new()
        .quiet(false)
        .verbosity(3)
        .timestamp(stderrlog::Timestamp::Millisecond)
        .init()
        .unwrap();
    let args = Args::parse();
    let addr = args.listen_address.parse().unwrap();
    let mut sk = vec![];
    assert!(read_or_generate_key(
        &args.mint_secret_key,
        &args.mint_public_key,
        &mut sk,
    ));
    // The clerk may be starting too: wait for its epoch key.
    let mut epoch_pk = std::fs::read(&args.epoch_public_key);
    for _ in 0..60 {
        if epoch_pk.is_ok() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        epoch_pk = std::fs::read(&args.epoch_public_key);
    }
    let epoch_pk = epoch_pk.expect("no epoch public key (run the clerk!)");
    let epoch = TrustedEpoch::new(args.clerk_uri, epoch_pk);
    let mint = BrioletteMint::new(sk, epoch, args.tokenmap_uri).unwrap();
    tonic::transport::Server::builder()
        .add_service(MintServer::new(mint))
        .serve(addr)
        .await?;
    Ok(())
}
