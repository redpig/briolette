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

use briolette_proto::briolette::registrar::registrar_server::RegistrarServer;
use briolette_proto::briolette::registrar::SecurityLevel;
use briolette_registrar::server::BrioletteRegistrar;

use clap::Parser as ClapParser;
use std::path::PathBuf;
use tokio;
// Provides Registrar for ErrRegistrar

// Registrar secrets
// - Now - files
// - Future - Crypto APIs
// Registrar public
// - Now - from secret
// - Future - config server call (TTC gets all valid NAC public)
//
// So we need two registrar mains
// - Common TTC registrar
// - Example NAC registrar
// NAC registrar should provide:
// - TTC Registrar URI(s)
// - TTC Public Key(s)
// - TTC Group Public Key(s)
// So that a client can get their NAC then
// - Make a call to each TTC
// - Verify the reply credential
// Don't assume calls are over TLS but for gRPC they should be.
// The NAC could provide a trust root bundle for their client such that
// they aren't dependent on private CA registrars.
// So the common registrar protocol should be able to return TTC trust roots
// - This allows TTC Issuers to provide their officially supported GPKs
//   at any point - e.g., if a TTC GPK is being aged outGPK(s)
// - This allows NAC issuer to provide the TTC info to bootstrap
//   And also enable any other supports TTC
//  Seems like a split protocol will be better anyway
//  TTC _only_ needs a NAC signature.

#[derive(ClapParser, Debug)]
#[command(author, version, about, long_about = None)]
struct Args {
    // Logging verbosity
    #[arg(short = 'v', long, value_name = "NUMBER", default_value = "3")]
    verbosity: usize,
    // Logging quietude
    #[arg(short = 'q', long, action)]
    quiet: bool,
    #[arg(short = 'g', long, action, default_value = "true")]
    generate: bool,
    // Address to listen on
    #[arg(
        short = 'l',
        long,
        value_name = "IP:PORT",
        default_value = "[::1]:50051"
    )]
    listen_address: String,
    #[arg(
        short = 'n',
        long = "nac_issuer_gpk",
        value_name = "FILE",
        default_value = "data/registrar/nac_issuer.gpk"
    )]
    network_access_credential_issuer_group_public_key: PathBuf,
    // Path to Epoch secret signing key
    #[arg(
        short = 'N',
        long = "nac_issuer_secret",
        value_name = "FILE",
        default_value = "data/registrar/nac_issuer.sk"
    )]
    network_access_credential_issuer_secret_key: PathBuf,

    #[arg(
        short = 't',
        long = "ttc_issuer_gpk",
        value_name = "FILE",
        default_value = "data/registrar/ttc_issuer.gpk"
    )]
    token_transfer_credential_issuer_group_public_key: PathBuf,
    // Path to Epoch secret signing key
    #[arg(
        short = 'T',
        long = "ttc_issuer_secret",
        value_name = "FILE",
        default_value = "data/registrar/ttc_issuer.sk"
    )]
    token_transfer_credential_issuer_secret_key: PathBuf,

    // Per-security-level NAC issuer keypairs.  When provided, the
    // registrar assigns wallets to different NAC groups based on
    // hardware attestation strength.  All wallets share the same
    // TTC group so they can transact — the clerk uses the NAC GPK
    // to determine ticket lifetime and other policy.
    #[arg(long, value_name = "FILE")]
    nac_low_issuer_gpk: Option<PathBuf>,
    #[arg(long, value_name = "FILE")]
    nac_low_issuer_secret: Option<PathBuf>,
    #[arg(long, value_name = "FILE")]
    nac_medium_issuer_gpk: Option<PathBuf>,
    #[arg(long, value_name = "FILE")]
    nac_medium_issuer_secret: Option<PathBuf>,
    #[arg(long, value_name = "FILE")]
    nac_high_issuer_gpk: Option<PathBuf>,
    #[arg(long, value_name = "FILE")]
    nac_high_issuer_secret: Option<PathBuf>,

    /// Reject Algorithm::NONE registrations. In production, this should
    /// be enabled to require hardware attestation for all wallets.
    #[arg(long, action)]
    require_attestation: bool,

    /// A trusted Android Key Attestation root certificate, DER. Repeat for
    /// several. With none, Android attestations are refused.
    #[arg(long, value_name = "FILE")]
    android_root: Vec<PathBuf>,
    /// A trusted Android app, as PACKAGE=SIGNER_SHA256_HEX (the SHA-256 of
    /// its signing certificate). Repeat for several.
    #[arg(long, value_name = "PACKAGE=HEX")]
    android_app: Vec<String>,
    /// Accept Android devices whose bootloader is unlocked or boot unverified.
    #[arg(long, action)]
    allow_unlocked: bool,
    /// A trusted Apple App Attest root certificate, DER. Repeat for several.
    /// With none, iOS attestations are refused.
    #[arg(long, value_name = "FILE")]
    ios_root: Vec<PathBuf>,
    /// A trusted iOS app id, as TEAMID.bundle.id. Repeat for several.
    #[arg(long, value_name = "ID")]
    ios_app_id: Vec<String>,
    /// Accept App Attest's development environment.
    #[arg(long, action)]
    allow_ios_development: bool,
    /// A trusted card manufacturer CA public key, SEC1 (uncompressed or
    /// compressed P-256). Repeat for several. With none, card attestations
    /// are refused.
    #[arg(long, value_name = "FILE")]
    card_ca: Vec<PathBuf>,

    /// TLS certificate PEM file. When provided with --tls-key, enables TLS.
    #[arg(long, value_name = "FILE")]
    tls_cert: Option<PathBuf>,

    /// TLS private key PEM file.
    #[arg(long, value_name = "FILE")]
    tls_key: Option<PathBuf>,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    stderrlog::new()
        .quiet(args.quiet)
        .verbosity(args.verbosity)
        .timestamp(stderrlog::Timestamp::Millisecond)
        .init()
        .unwrap();

    // Collect per-level NAC keypair paths, if any are provided.
    let mut level_keys: Vec<(SecurityLevel, PathBuf, PathBuf)> = vec![];
    if let (Some(sk), Some(gpk)) = (&args.nac_low_issuer_secret, &args.nac_low_issuer_gpk) {
        level_keys.push((SecurityLevel::Low, sk.clone(), gpk.clone()));
    }
    if let (Some(sk), Some(gpk)) = (&args.nac_medium_issuer_secret, &args.nac_medium_issuer_gpk) {
        level_keys.push((SecurityLevel::Medium, sk.clone(), gpk.clone()));
    }
    if let (Some(sk), Some(gpk)) = (&args.nac_high_issuer_secret, &args.nac_high_issuer_gpk) {
        level_keys.push((SecurityLevel::High, sk.clone(), gpk.clone()));
    }

    let mut registrar = if level_keys.is_empty() {
        BrioletteRegistrar::new(
            args.generate,
            &args.network_access_credential_issuer_secret_key,
            &args.network_access_credential_issuer_group_public_key,
            &args.token_transfer_credential_issuer_secret_key,
            &args.token_transfer_credential_issuer_group_public_key,
        )
    } else {
        let level_refs: Vec<(SecurityLevel, &std::path::Path, &std::path::Path)> = level_keys
            .iter()
            .map(|(l, s, g)| (*l, s.as_path(), g.as_path()))
            .collect();
        BrioletteRegistrar::new_tiered(
            args.generate,
            &args.network_access_credential_issuer_secret_key,
            &args.network_access_credential_issuer_group_public_key,
            &args.token_transfer_credential_issuer_secret_key,
            &args.token_transfer_credential_issuer_group_public_key,
            &level_refs,
        )
    };
    registrar.require_attestation = args.require_attestation;
    registrar.attestation = attestation_policy(&args)?;
    let addr = args.listen_address.parse().unwrap();
    let mut server = tonic::transport::Server::builder();
    if let (Some(cert), Some(key)) = (&args.tls_cert, &args.tls_key) {
        let tls_config = briolette_proto::tls::server_tls_config(cert, key, None)?;
        server
            .tls_config(tls_config)?
            .add_service(RegistrarServer::new(registrar))
            .serve(addr)
            .await?;
    } else {
        server
            .add_service(RegistrarServer::new(registrar))
            .serve(addr)
            .await?;
    }
    Ok(())
}

/// What the registrar trusts for hardware attestation, from its arguments.
fn attestation_policy(args: &Args) -> Result<briolette_registrar::attestation::AttestationPolicy, Box<dyn std::error::Error>> {
    use briolette_registrar::attestation::{AndroidApp, AttestationPolicy};
    let read = |p: &PathBuf| std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()));
    let mut android_apps = vec![];
    for a in &args.android_app {
        let (package, hex) = a.split_once('=').ok_or_else(|| format!("--android-app {a}: expected PACKAGE=SIGNER_SHA256_HEX"))?;
        let signer_sha256 = (0..hex.len())
            .step_by(2)
            .map(|i| hex.get(i..i + 2).and_then(|b| u8::from_str_radix(b, 16).ok()))
            .collect::<Option<Vec<u8>>>()
            .filter(|d| d.len() == 32)
            .ok_or_else(|| format!("--android-app {a}: the signer digest must be 64 hex digits"))?;
        android_apps.push(AndroidApp { package: package.into(), signer_sha256 });
    }
    let mut card_ca_keys = vec![];
    for p in &args.card_ca {
        card_ca_keys.push(p256::ecdsa::VerifyingKey::from_sec1_bytes(&read(p)?).map_err(|e| format!("{}: {e}", p.display()))?);
    }
    Ok(AttestationPolicy {
        android_roots: args.android_root.iter().map(read).collect::<Result<_, _>>()?,
        android_apps,
        allow_unlocked: args.allow_unlocked,
        ios_roots: args.ios_root.iter().map(read).collect::<Result<_, _>>()?,
        ios_app_ids: args.ios_app_id.clone(),
        allow_ios_development: args.allow_ios_development,
        card_ca_keys,
    })
}
