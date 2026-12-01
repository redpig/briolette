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

//! Mints the current epoch's tickets: for each ticket class the epoch lists,
//! a stock of tickets in every usable group, to that class's treasury. It
//! holds the ticket mint keys, so it runs with the epoch generator rather
//! than in the clerk server, which only issues from the stock.

use briolette_clerk::tickets;
use briolette_proto::briolette::clerk::clerk_client::ClerkClient;
use briolette_proto::briolette::clerk::EpochRequest;
use briolette_proto::group_bitfield;
use briolette_proto::BrioletteClientHelper;
use clap::Parser as ClapParser;
use log::info;
use std::path::PathBuf;
use tonic::transport::Uri;

#[derive(ClapParser, Debug)]
#[command(author, version, about = "mints the current epoch's ticket stock")]
struct Args {
    // Directory with the ticket mint keys, the treasuries and the stock.
    #[arg(short = 'T', long, value_name = "DIR", default_value = "data/clerk")]
    ticket_dir: PathBuf,
    // Tickets to mint in each usable group, for each class.
    #[arg(short = 'n', long, value_name = "COUNT", default_value = "16")]
    count: usize,
    // Clerk server URI, for the current epoch.
    #[arg(long, value_name = "URI", default_value = "http://[::1]:50052")]
    clerk_uri: String,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    stderrlog::new()
        .quiet(false)
        .verbosity(2)
        .timestamp(stderrlog::Timestamp::Millisecond)
        .init()
        .unwrap();
    let args = Args::parse();
    let mut client = ClerkClient::multiconnect(&Uri::try_from(args.clerk_uri.clone())?).await?;
    let update = client
        .get_epoch(EpochRequest::default())
        .await?
        .into_inner()
        .update
        .ok_or("the clerk has no epoch yet")?;
    let (data, extended) = (
        update.data.ok_or("the epoch has no data")?,
        update.extended_data.ok_or("the epoch has no extended data")?,
    );
    let groups = group_bitfield::usable_groups(&data.group_bitfield);
    for class in &extended.ticket_classes {
        match tickets::mint_stock(&args.ticket_dir, class.lifetime, data.epoch, &groups, args.count)
        {
            Ok(minted) => info!(
                "minted {minted} tickets with lifetime {} for epoch {}",
                class.lifetime, data.epoch
            ),
            // Each class's batch for an epoch is minted once.
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => info!("{e}"),
            Err(e) => return Err(e.into()),
        }
    }
    // Marks the stock complete for the epoch.
    std::fs::write(args.ticket_dir.join("stock").join("epoch"), data.epoch.to_string())?;
    Ok(())
}
