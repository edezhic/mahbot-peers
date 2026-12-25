//! The one way a directory entry this crate has acknowledged is made durable: after a create,
//! rename, hard link or removal, the directory holding the entry is flushed with the platform's
//! own directory flush. A file's own sync does not make its directory entry durable — on macOS
//! with a full sync it does not either — so a change is reported only once its entry is.
//!
//! On unix the directory is opened read-only with `O_DIRECTORY`; Windows has no directory flush
//! without write access, so the directory is opened with `FILE_FLAG_BACKUP_SEMANTICS` and write
//! access before `FlushFileBuffers`. Both flush through `File::sync_all`.
//!
//! A rename from a temporary staged in another directory is durable only when both directories
//! are flushed; [`same_filesystem`] answers whether one rename can publish across two resolved
//! directories at all.

use std::io;
use std::path::Path;

/// Flush the directory holding `path`, so the entry just created, renamed, linked or removed there
/// is durable before the call that made it returns.
pub(crate) fn sync_parent(path: &Path) -> io::Result<()> {
    match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => sync_dir(dir),
        Some(_) => sync_dir(Path::new(".")),
        None => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the path has no directory",
        )),
    }
}

/// Whether two directories are on the same filesystem, so one rename can publish between them.
#[cfg(unix)]
pub(crate) fn same_filesystem(a: &Path, b: &Path) -> io::Result<bool> {
    use std::os::unix::fs::MetadataExt;
    let a = std::fs::metadata(a)?;
    let b = std::fs::metadata(b)?;
    Ok(a.dev() == b.dev())
}

/// Whether two directories are on the same filesystem, so one rename can publish between them.
#[cfg(windows)]
pub(crate) fn same_filesystem(a: &Path, b: &Path) -> io::Result<bool> {
    Ok(volume_of(a)? == volume_of(b)?)
}

/// The serial number of the volume holding `dir`, read from the directory's own handle.
#[cfg(windows)]
fn volume_of(dir: &Path) -> io::Result<u32> {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_FLAG_BACKUP_SEMANTICS, GetFileInformationByHandle,
    };
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(dir)?;
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    if unsafe { GetFileInformationByHandle(file.as_raw_handle().cast(), &raw mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(info.dwVolumeSerialNumber)
}

/// Flush `dir`, so every entry it holds is durable.
pub(crate) fn sync_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut options = std::fs::OpenOptions::new();
        options.read(true).custom_flags(libc::O_DIRECTORY);
        options.open(dir)?.sync_all()
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS;
        std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(dir)?
            .sync_all()
    }
}
