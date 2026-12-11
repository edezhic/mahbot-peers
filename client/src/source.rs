//! The files this client offers. A transfer's name is one path component and never a path, so
//! joining it onto the directory is the whole of the resolution. The library never hashes a
//! transferred file: the digest is taken here over the same bytes, so the receiver's check is end
//! to end.

use std::fs::File;
use std::io::{Read as _, Seek as _, SeekFrom};
use std::path::PathBuf;

use aws_lc_rs::digest::{Context, SHA256};
use mahbot_peers::peer::{Digest, Read, Source, TransferName};

const HASH_BUFFER: usize = 64 * 1024;

pub struct Files {
    dir: PathBuf,
}

impl Files {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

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
        let digest = Digest::from_slice(context.finish().as_ref())
            .expect("a SHA-256 digest is thirty-two bytes");
        Ok((length, digest))
    }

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
