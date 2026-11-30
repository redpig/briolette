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

pub mod briolette;

// TODO(redpig) Bump these out into a separate helper crate to keep the dependencies
// lighter.
use http;
use hyper_util::rt::TokioIo;
use log::*;
use tokio::net::UnixStream;
use tonic::transport::{Endpoint, Uri};
use tower::service_fn;

// Helpers
/// Writes `data` to `path` so that only the owner can read or write it on Unix.
///
/// Use this for secret keys and for state that contains them. A new file is
/// created with mode 0600, and an existing file is set to 0600 before the new
/// contents are written.
pub fn write_secret_file<P: AsRef<std::path::Path>, D: AsRef<[u8]>>(
    path: P,
    data: D,
) -> std::io::Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(data.as_ref())
}

/// The revoked ticket groups in `EpochData.group_bitfield`: group `n` is bit
/// `n % 8` (least significant first) of byte `n / 8`, and a set bit means
/// the group is revoked. A bitfield of `len` bytes covers groups
/// `0..len * 8`.
pub mod group_bitfield {
    /// The number of bytes a bitfield needs for `group_count` groups.
    pub fn bytes_for(group_count: u32) -> usize {
        group_count.div_ceil(8) as usize
    }

    /// The number of groups a bitfield covers.
    pub fn group_count(bitfield: &[u8]) -> u32 {
        (bitfield.len() * 8) as u32
    }

    /// Mark `group` revoked. Returns false if the bitfield doesn't cover it.
    pub fn revoke(bitfield: &mut [u8], group: u32) -> bool {
        match bitfield.get_mut((group / 8) as usize) {
            Some(byte) => {
                *byte |= 1 << (group % 8);
                true
            }
            None => false,
        }
    }

    /// Whether `group` is revoked. A group the bitfield doesn't cover is not
    /// valid at all; check it with `group_count` first.
    pub fn is_revoked(bitfield: &[u8], group: u32) -> bool {
        bitfield
            .get((group / 8) as usize)
            .is_some_and(|byte| byte & (1 << (group % 8)) != 0)
    }

    /// The groups that may be used: covered by the bitfield and not revoked.
    pub fn usable_groups(bitfield: &[u8]) -> Vec<u32> {
        (0..group_count(bitfield))
            .filter(|g| !is_revoked(bitfield, *g))
            .collect()
    }
}

pub mod vec_utils {
    pub fn vec_equal(l: &Vec<u8>, r: &Vec<u8>) -> bool {
        l.len() == r.len() && l.iter().zip(r).all(|(a, b)| *a == *b)
    }
}
#[tonic::async_trait]
pub trait BrioletteClientHelper: Sized {
    // Wraps the call to TonicClient::new(Channel)
    fn new_wrapper(channel: tonic::transport::Channel) -> Self;

    // Add support for the socket://localhost URI scheme and authority which
    // enables easy switching between UNIX domain sockets and TCP.
    async fn multiconnect(uri: &http::Uri) -> Result<Box<Self>, tonic::transport::Error> {
        let tonic_uri = tonic::transport::Uri::from_parts(uri.clone().into_parts()).unwrap();
        let channel = match tonic_uri.scheme_str() {
            Some("socket") => {
                Endpoint::from(tonic_uri.clone())
                    .connect_with_connector(service_fn(|luri: Uri| async move {
                        info!("Connecting to socket at {:?}", luri);
                        // N.b., format!() is used to extract path() without creating a local reference in this
                        //       function, which will then go out of scope.
                        // TODO(redpig) Send pull request updating uds example in tonic.
                        Ok::<_, std::io::Error>(TokioIo::new(UnixStream::connect(format!("{}", luri.path())).await?))
                    }))
            }.await,
            _ => Endpoint::from(uri.clone()).connect().await,
        };
        if channel.is_ok() {
            trace!("Client channel connection established");
            Ok(Box::new(Self::new_wrapper(channel.unwrap())))
        } else {
            Err(channel.err().unwrap())
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::write_secret_file;
    use std::os::unix::fs::PermissionsExt;

    fn temp_path(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("briolette-{}-{}", name, std::process::id()))
    }

    #[test]
    fn write_secret_file_creates_owner_only() {
        let path = temp_path("secret-new");
        let _ = std::fs::remove_file(&path);
        write_secret_file(&path, b"secret").unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(std::fs::read(&path).unwrap(), b"secret");
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn write_secret_file_tightens_existing_file() {
        let path = temp_path("secret-existing");
        std::fs::write(&path, b"old contents that are longer").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        write_secret_file(&path, b"new").unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(std::fs::read(&path).unwrap(), b"new");
        std::fs::remove_file(&path).unwrap();
    }
}

#[cfg(test)]
mod group_bitfield_tests {
    #[test]
    fn group_bitfield_layout() {
        use super::group_bitfield::*;
        assert_eq!(bytes_for(64), 8);
        assert_eq!(bytes_for(65), 9);
        assert_eq!(bytes_for(0), 0);
        let mut bits = vec![0u8; bytes_for(64)];
        assert_eq!(group_count(&bits), 64);
        assert!(revoke(&mut bits, 0));
        assert!(revoke(&mut bits, 9));
        assert!(revoke(&mut bits, 63));
        assert!(!revoke(&mut bits, 64));
        assert_eq!(bits, vec![0b0000_0001, 0b0000_0010, 0, 0, 0, 0, 0, 0b1000_0000]);
        assert!(is_revoked(&bits, 9));
        assert!(!is_revoked(&bits, 8));
        assert!(!is_revoked(&bits, 64));
        let usable = usable_groups(&bits);
        assert_eq!(usable.len(), 61);
        assert!(!usable.contains(&9) && usable.contains(&10));
    }
}
