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

use crate::server::BrioletteRegistrar;
use briolette_proto::briolette::clerk::EpochVerify;
use briolette_proto::briolette::registrar::registrar_server::Registrar;
use briolette_proto::briolette::registrar::{
    ChallengesReply, ChallengesRequest, NacGroupsReply, NacGroupsRequest, RegisterReply,
    RegisterRequest, RejoinReply, RejoinRequest,
};
use tonic::{Request, Response, Status};

use std::convert::Into;

#[tonic::async_trait]
impl Registrar for BrioletteRegistrar {
    async fn register_call(
        &self,
        request: Request<RegisterRequest>,
    ) -> Result<Response<RegisterReply>, Status> {
        let message = request.into_inner();
        let maybe_reply = self.register_call_impl(&message);
        match maybe_reply {
            Ok(reply) => Ok(Response::new(reply)),
            Err(status) => Err(status.into()),
        }
    }

    async fn rejoin_call(
        &self,
        request: Request<RejoinRequest>,
    ) -> Result<Response<RejoinReply>, Status> {
        match self.rejoin_call_impl(&request.into_inner()) {
            Ok(reply) => Ok(Response::new(reply)),
            Err(status) => Err(status.into()),
        }
    }

    async fn challenges_call(
        &self,
        request: Request<ChallengesRequest>,
    ) -> Result<Response<ChallengesReply>, Status> {
        match self.challenges_call_impl(&request.into_inner()) {
            Ok(reply) => Ok(Response::new(reply)),
            Err(status) => Err(status.into()),
        }
    }

    async fn nac_groups_call(
        &self,
        request: Request<NacGroupsRequest>,
    ) -> Result<Response<NacGroupsReply>, Status> {
        // The keys for checking challenge evidence come from the trusted
        // epoch, if it is signed by the epoch key. Without them, no challenge
        // is proven and no group is replaced.
        let request = request.into_inner();
        let epoch_key = self
            .epoch_public_key_path
            .as_ref()
            .and_then(|p| std::fs::read(p).ok());
        let trusted = match (&request.trusted_epoch, epoch_key) {
            (Some(epoch), Some(key))
                if epoch.data.is_some()
                    && epoch.extended_data.is_some()
                    && epoch.verify(&key).is_ok() =>
            {
                epoch.extended_data.clone()
            }
            _ => None,
        }
        .unwrap_or_default();
        let tickets = trusted.ticket_trust();
        match self.nac_groups_call_impl(&request, &trusted.mint_signing_keys, &tickets) {
            Ok(reply) => Ok(Response::new(reply)),
            Err(status) => Err(status.into()),
        }
    }
}
