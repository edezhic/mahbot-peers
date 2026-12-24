//! The one way a directory entry this crate has acknowledged is made durable: after a create,
//! rename, hard link or removal, the directory holding the entry is flushed with the platform's
//! own directory flush. A file's own sync does not make its directory entry durable — on macOS
//! with a full sync it does not either — so a change is reported only once its entry is.
//!
//! On unix the directory is opened read-only with `O_DIRECTORY`; Windows has no directory flush
//! without write access, so the directory is opened with `FILE_FLAG_BACKUP_SEMANTICS` and write
//! access before `FlushFileBuffers`. Both flush through `File::sync_all`.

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

/// Flush `dir`, so every entry it holds is durable.
fn sync_dir(dir: &Path) -> io::Result<()> {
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
