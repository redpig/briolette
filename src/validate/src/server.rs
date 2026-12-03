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

use briolette_proto::briolette::clerk::TrustedEpoch;
use briolette_proto::briolette::token;
use briolette_proto::briolette::token::TokenVerify;
use briolette_proto::briolette::tokenmap::token_map_client::TokenMapClient;
use briolette_proto::briolette::tokenmap::UpdateRequest;
use briolette_proto::briolette::validate::{ValidateTokensReply, ValidateTokensRequest};
use briolette_proto::briolette::Version;
use briolette_proto::briolette::{Error as BrioletteError, ErrorCode as BrioletteErrorCode};
use briolette_proto::briolette::{ServiceMapInterface, ServiceName};
use briolette_proto::BrioletteClientHelper;

use tonic::transport::Uri;

use log::*;

pub struct BrioletteValidate {
    tokenmap_uri: String,
    // The clerk's epoch, whose trust bundle says which tokens are valid.
    epoch: TrustedEpoch,
}
impl BrioletteValidate {
    /// A validator following `epoch`, checking tokens against the tokenmap
    /// at `tokenmap_uri`.
    pub fn new(epoch: TrustedEpoch, tokenmap_uri: String) -> Self {
        Self {
            tokenmap_uri,
            epoch,
        }
    }

    /// The tokenmap URI that `epoch`'s trust bundle lists.
    pub async fn tokenmap_uri(epoch: &TrustedEpoch) -> Result<String, BrioletteErrorCode> {
        // TODO -- move the service mtch to proto lib
        let bundle = epoch.bundle().await?;
        let Some(uri) = bundle.service_map.get(ServiceName::Tokenmap).first().cloned() else {
            error!("the trust bundle does not list a tokenmap URI");
            return Err(BrioletteErrorCode::InvalidMissingFields);
        };
        Ok(uri)
    }

    pub async fn validate_tokens_impl(
        &self,
        request: &ValidateTokensRequest,
    ) -> Result<ValidateTokensReply, BrioletteError> {
        trace!("validate_tokens: request = {:?}", &request);
        // 1. Validate the version
        if request.version != Version::Current as i32 {
            return Err(BrioletteError {
                code: BrioletteErrorCode::InvalidVersion.into(),
            });
        }

        // 2. Check for the arguments
        if request.tokens.len() == 0 {
            return Err(BrioletteError {
                code: BrioletteErrorCode::InvalidMissingFields.into(),
            });
        }
        // 3. Verify each token under the epoch's trust bundle.
        let bundle = self
            .epoch
            .bundle()
            .await
            .map_err(|code| BrioletteError { code: code.into() })?;
        let tickets = bundle.ticket_trust();
        for token in request.tokens.iter() {
            token.verify(
                &bundle.mint_signing_keys,
                &tickets,
            )?;
        }
        // 4. Check these cryptographically valid tokens against the tokenmap
        // TODO: make this more sensible
        let mut reply = ValidateTokensReply::default();
        for token in request.tokens.iter() {
            if Self::check_tokenmap(token.clone(), &self.tokenmap_uri)
                .await
                .is_err()
            {
                // TODO: add some metrics
                error!("bad token detected");
                reply.ok.push(false);
            } else {
                reply.ok.push(true);
            }
        }
        return Ok(reply);
    }

    // TODO(redpig) move this onto a Token trait
    async fn check_tokenmap(token: token::Token, tokenmap_uri: &String) -> Result<(), ()> {
        let uri: Uri = tokenmap_uri.parse().map_err(|_| ())?;
        let base = token.base.as_ref().ok_or(())?;
        if let Ok(mut client) = TokenMapClient::multiconnect(&uri).await {
            trace!("connected to tokenmap!");
            let request = UpdateRequest {
                id: base.signature.clone(),
                token: Some(token.clone()),
            };
            if let Ok(response) = client.update(request).await {
                // This shouldn't happen, but this is a reminder that it could.
                let msg = response.into_inner();
                if msg.abuse_detected {
                    return Err(());
                }
                return Ok(());
            }
        }
        error!("failed to connected to the tokenmap: {}", uri.clone());
        Err(())
    }
}
