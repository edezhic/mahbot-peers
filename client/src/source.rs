//! The files this client offers: a directory read by name, and the length and digest an offer
//! carries.
//!
//! A transfer's name is one path component and never a path — [`TransferName::new`] refuses a
//! separator — so joining it onto the directory is the whole of the resolution here. Nothing else
//! is offered: a name this client cannot read is a failed transfer, not a second search.
//!
//! The library never hashes a transferred file: the digest is the product's, taken here over the
//! same bytes the transfer will read, so the receiving machine's check is end to end.

use std::fs::File;
use std::io::{Read as _, Seek as _, SeekFrom};
use std::path::PathBuf;

use aws_lc_rs::digest::{Context, SHA256};
use mahbot_peers::peer::{Digest, Read, Source, TransferName};

/// The buffer one hashing pass reads at a time: a page-friendly size that keeps the digest's
/// memory fixed whatever the file's length.
const HASH_BUFFER: usize = 64 * 1024;

/// A directory of files this machine offers.
pub struct Files {
    dir: PathBuf,
}

impl Files {
    /// The directory to offer files from.
    ///
    /// The client checks that it exists before the machine is opened, so nothing is checked here:
    /// a name this client cannot read is a failed transfer, and its reason is the transfer's.
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    /// The length and SHA-256 digest of the file `name`, read once.
    pub fn measure(&self, name: &TransferName) -> Result<(u64, Digest), String> {
        let path = self.path_of(name);
        let mut file = File::open(&path)
            .map_err(|error| format!("the file {} could not be read: {error}", path.display()))?;
        let mut context = Context::new(&SHA256);
        let mut buffer = vec![0u8; HASH_BUFFER];
        let mut length = 0u64;
        loop {
            let count = file.read(&mut buffer).map_err(|error| {
                format!("the file {} could not be read: {error}", path.display())
            })?;
            if count == 0 {
                break;
            }
            let chunk = &buffer[..count];
            context.update(chunk);
            length += count as u64;
        }
        // A SHA-256 digest is thirty-two bytes by definition, so the constructor cannot refuse it.
        let digest = Digest::from_slice(context.finish().as_ref())
            .expect("a SHA-256 digest is thirty-two bytes");
        Ok((length, digest))
    }

    /// The path one offered name reads.
    fn path_of(&self, name: &TransferName) -> PathBuf {
        self.dir.join(name.as_str())
    }
}

impl Source for Files {
    fn read(&self, name: &TransferName, offset: u64, into: &mut [u8]) -> Read {
        let path = self.path_of(name);
        let Ok(mut file) = File::open(&path) else {
            return Read::Failed;
        };
        if file.seek(SeekFrom::Start(offset)).is_err() {
            return Read::Failed;
        }
        match file.read(into) {
            Ok(0) => Read::Ended,
            Ok(count) => Read::Bytes(count),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => Read::NotNow,
            Err(_) => Read::Failed,
        }
    }
}
