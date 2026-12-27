//! Who may reach the key file, and who may change what a directory holds: nobody but the owner,
//! and on Windows the two system accounts a backup needs.
//! unix: mode bits and the owning account. macOS: that, plus the extended access list.
//! Windows: a protected DACL whose owner is this process's account.
//! A file another account can reach is refused, not read.

use std::fmt;
use std::fs::File;
use std::path::{Path, PathBuf};

use crate::retry::Retry;

#[cfg(unix)]
mod unix;
#[cfg(unix)]
use unix as platform;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows as platform;

/// The fact in words and the repair where the rule can build one. `Display` prints the fact alone:
/// the command needs the path, so it is built when the message is printed. `write_finding` prints
/// the whole file-error form, `"{path} {fault}: {fact}"` with its optional `; {remedy}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Insecurity {
    fact: String,
    repair: Option<Repair>,
    verdict: Verdict,
    /// A link or a non-regular file at a path the crate expects a private file at: the path itself
    /// is the fault, so deletion is the repair.
    remove_path: bool,
}

/// Every cause is a finding except an access list the platform would not read, which has none: a
/// finding is a person's to repair, a rule that could not look is the moment's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verdict {
    Reachable,
    Unjudged,
}

impl Insecurity {
    pub(crate) fn of(cause: &Cause) -> Self {
        Self {
            fact: cause.to_string(),
            repair: cause.repair(),
            verdict: cause.verdict(),
            remove_path: cause.remove_path(),
        }
    }

    #[must_use]
    pub fn fact(&self) -> &str {
        &self.fact
    }

    /// Whether trying the same operation again later, with nobody changing anything, may succeed,
    /// and the shortest relative wait the library knows.
    #[must_use]
    pub const fn retry(&self) -> Retry {
        match self.verdict {
            Verdict::Reachable => Retry::Never,
            Verdict::Unjudged => Retry::Now,
        }
    }

    #[must_use]
    pub const fn person_can_help(&self) -> bool {
        matches!(self.verdict, Verdict::Reachable)
    }

    pub(crate) const fn fault(&self) -> &'static str {
        match self.verdict {
            Verdict::Reachable => "is not private",
            Verdict::Unjudged => "could not be judged",
        }
    }

    /// A rule the platform would not let look has no finding, so it names nothing: a repair
    /// sentence would send an operator after a fault that is the moment's.
    pub(crate) const fn change(&self) -> Option<&'static str> {
        match self.verdict {
            Verdict::Reachable => Some("the directory or its owner is what has to change"),
            Verdict::Unjudged => None,
        }
    }

    /// The one accessor, so the command built from it and the key-file refusal cannot disagree.
    pub(crate) const fn repair(&self) -> Option<Repair> {
        self.repair
    }

    /// Write the file-error form `"{path} {fault}: {fact}"`, then the repair command when the rule
    /// has one. The command names the path: one with "it" in place of a path is not runnable.
    /// `RootRefusal` prefixes its own words to this form.
    pub(crate) fn write_finding(&self, f: &mut fmt::Formatter<'_>, path: &Path) -> fmt::Result {
        write!(f, "{} {}: {self}", path.display(), self.fault())?;
        match self.remedy(path) {
            Some(command) => write!(f, "; {command}"),
            None => Ok(()),
        }
    }

    /// The file-error form with the removal repair for a path that is itself the fault: a link or
    /// a non-regular file at a path this crate expects a private file at is deleted. Ownership or
    /// access-list faults on a directory are not file-path faults and never advise deleting it.
    pub(crate) fn write_file_finding(
        &self,
        f: &mut fmt::Formatter<'_>,
        path: &Path,
    ) -> fmt::Result {
        self.write_finding(f, path)?;
        if self.remove_path {
            f.write_str("; the repair is deleting this file")?;
        }
        Ok(())
    }

    /// The quoting is the shell of the platform that produced the refusal, decided by the cause
    /// rather than by the host: `chmod` takes a POSIX argument and `icacls` a `cmd.exe` one.
    #[must_use]
    pub fn remedy(&self, path: &Path) -> Option<Remedy> {
        self.repair().map(|repair| repair.command(path))
    }
}

impl fmt::Display for Insecurity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.fact)
    }
}

/// The one place each fact is worded: a reader supplies what it found, and this words the fact and
/// names the repair, so two sites cannot say the same thing differently.
pub(crate) enum Cause {
    #[cfg(any(unix, feature = "internals"))]
    FileMode {
        bits: u32,
    },
    #[cfg(any(unix, feature = "internals"))]
    DirectoryMode {
        bits: u32,
    },
    #[cfg(any(unix, feature = "internals"))]
    DirectoryUnreadable {
        bits: u32,
    },
    #[cfg(any(unix, feature = "internals"))]
    HolderMode {
        bits: u32,
    },
    #[cfg(any(unix, feature = "internals"))]
    ForeignOwner {
        owner: u32,
        me: u32,
    },
    Link,
    NotRegularFile,
    NotDirectory,
    UnreadableAccess {
        error: std::io::Error,
    },
    #[cfg(any(target_os = "macos", feature = "internals"))]
    ExtendedEntry,
    #[cfg(any(target_os = "macos", feature = "internals"))]
    ExtendedWrite,
    #[cfg(any(windows, feature = "internals"))]
    NoOwner,
    #[cfg(any(windows, feature = "internals"))]
    ForeignWindowsOwner {
        owner: String,
    },
    #[cfg(any(windows, feature = "internals"))]
    NoAccessList,
    #[cfg(any(windows, feature = "internals"))]
    InheritedList,
    #[cfg(any(windows, feature = "internals"))]
    InheritedWriteList,
    #[cfg(any(windows, feature = "internals"))]
    NamedStranger {
        name: String,
    },
    #[cfg(any(windows, feature = "internals"))]
    NamedStrangerWrite {
        name: String,
    },
    #[cfg(any(windows, feature = "internals"))]
    UnattributableEntry,
    #[cfg(any(windows, feature = "internals"))]
    UnattributableWriteEntry,
}

impl fmt::Display for Cause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            #[cfg(any(unix, feature = "internals"))]
            Self::FileMode { bits } => {
                write!(
                    f,
                    "group or other permission bits are set (mode {bits:04o})"
                )
            }
            #[cfg(any(unix, feature = "internals"))]
            Self::DirectoryMode { bits } => write!(
                f,
                "group or other permission bits let another account write in it (mode {bits:04o})"
            ),
            #[cfg(any(unix, feature = "internals"))]
            Self::DirectoryUnreadable { bits } => {
                write!(f, "its owner cannot read and search it (mode {bits:04o})")
            }
            #[cfg(any(unix, feature = "internals"))]
            Self::HolderMode { bits } => write!(
                f,
                "an account other than its owner may create, remove or rename what is inside it \
                 (mode {bits:04o})"
            ),
            #[cfg(any(unix, feature = "internals"))]
            Self::ForeignOwner { owner, me } => write!(
                f,
                "it belongs to account {}, not to account {}",
                account(*owner),
                account(*me)
            ),
            Self::Link => f.write_str("it is a symbolic link, which is never followed"),
            Self::NotRegularFile => f.write_str("it is not a regular file"),
            Self::NotDirectory => f.write_str("it is not a directory"),
            Self::UnreadableAccess { error } => write!(f, "its access could not be read: {error}"),
            #[cfg(any(target_os = "macos", feature = "internals"))]
            Self::ExtendedEntry => {
                f.write_str("extended access entries allow an account other than the owner")
            }
            #[cfg(any(target_os = "macos", feature = "internals"))]
            Self::ExtendedWrite => f.write_str(
                "extended access entries let an account other than the owner write in the \
                 directory",
            ),
            #[cfg(any(windows, feature = "internals"))]
            Self::NoOwner => {
                f.write_str("it has no owner at all, so no account can be named as owning it")
            }
            #[cfg(any(windows, feature = "internals"))]
            Self::ForeignWindowsOwner { owner } => {
                write!(f, "it belongs to `{owner}`, which may rewrite the list")
            }
            #[cfg(any(windows, feature = "internals"))]
            Self::NoAccessList => {
                f.write_str("it carries no access list at all, so every account is allowed")
            }
            #[cfg(any(windows, feature = "internals"))]
            Self::InheritedList => f.write_str("its access list is inherited from the directory"),
            #[cfg(any(windows, feature = "internals"))]
            Self::InheritedWriteList => f.write_str(
                "its access list is inherited from the directory and lets an account other than \
                 the owner, SYSTEM or Administrators write in it",
            ),
            #[cfg(any(windows, feature = "internals"))]
            Self::NamedStranger { name } => write!(
                f,
                "it allows `{name}`, which is not the owner, SYSTEM or Administrators"
            ),
            #[cfg(any(windows, feature = "internals"))]
            Self::NamedStrangerWrite { name } => write!(
                f,
                "it allows `{name}`, which is not the owner, SYSTEM or Administrators, to write \
                 in it"
            ),
            #[cfg(any(windows, feature = "internals"))]
            Self::UnattributableEntry => f.write_str(
                "it has an access entry this reader cannot attribute to an account, which may \
                 allow an account that is not the owner, SYSTEM or Administrators",
            ),
            #[cfg(any(windows, feature = "internals"))]
            Self::UnattributableWriteEntry => f.write_str(
                "it has an access entry this reader cannot attribute to an account, which may let \
                 an account that is not the owner, SYSTEM or Administrators write in it",
            ),
        }
    }
}

impl Cause {
    fn verdict(&self) -> Verdict {
        match self {
            Self::UnreadableAccess { .. } => Verdict::Unjudged,
            _ => Verdict::Reachable,
        }
    }

    fn remove_path(&self) -> bool {
        matches!(self, Self::Link | Self::NotRegularFile)
    }

    fn repair(&self) -> Option<Repair> {
        match self {
            #[cfg(any(unix, feature = "internals"))]
            Self::FileMode { .. } => Some(Repair::FileMode),
            #[cfg(any(unix, feature = "internals"))]
            Self::DirectoryMode { .. } | Self::DirectoryUnreadable { .. } => {
                Some(Repair::DirectoryMode)
            }
            #[cfg(any(unix, feature = "internals"))]
            Self::HolderMode { .. } => Some(Repair::RemoveOthersWrite),
            #[cfg(any(target_os = "macos", feature = "internals"))]
            Self::ExtendedEntry | Self::ExtendedWrite => Some(Repair::ClearExtendedEntries),
            #[cfg(any(windows, feature = "internals"))]
            Self::NoOwner | Self::ForeignWindowsOwner { .. } => Some(Repair::SetOwner),
            #[cfg(any(windows, feature = "internals"))]
            Self::InheritedList | Self::InheritedWriteList => Some(Repair::ProtectWindowsList),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Remedy {
    command: String,
}

impl Remedy {
    #[must_use]
    pub fn command(&self) -> &str {
        &self.command
    }
}

impl fmt::Display for Remedy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.command)
    }
}

/// Crate-internal: the command is what a host acts on, and the kind is this module's business.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Repair {
    #[cfg(any(unix, feature = "internals"))]
    FileMode,
    #[cfg(any(unix, feature = "internals"))]
    DirectoryMode,
    #[cfg(any(unix, feature = "internals"))]
    RemoveOthersWrite,
    #[cfg(any(target_os = "macos", feature = "internals"))]
    ClearExtendedEntries,
    #[cfg(any(windows, feature = "internals"))]
    ProtectWindowsList,
    #[cfg(any(windows, feature = "internals"))]
    SetOwner,
}

/// The quoting follows the platform that produced the refusal, not the one printing it.
#[derive(Clone, Copy)]
enum Shell {
    #[cfg(any(unix, feature = "internals"))]
    Posix,
    #[cfg(any(windows, feature = "internals"))]
    Cmd,
}

impl Shell {
    fn quote(self, path: &Path) -> String {
        let text = path.display().to_string();
        match self {
            #[cfg(any(unix, feature = "internals"))]
            Self::Posix => format!("'{}'", text.replace('\'', r"'\''")),
            #[cfg(any(windows, feature = "internals"))]
            Self::Cmd => format!("\"{text}\""),
        }
    }
}

impl Repair {
    fn command(self, path: &Path) -> Remedy {
        #[cfg(any(unix, feature = "internals"))]
        let posix = Shell::Posix.quote(path);
        let command = match self {
            #[cfg(any(unix, feature = "internals"))]
            Self::FileMode => format!("chmod 600 {posix}"),
            #[cfg(any(unix, feature = "internals"))]
            Self::DirectoryMode => format!("chmod 700 {posix}"),
            #[cfg(any(unix, feature = "internals"))]
            Self::RemoveOthersWrite => format!("chmod go-w {posix}"),
            #[cfg(any(target_os = "macos", feature = "internals"))]
            Self::ClearExtendedEntries => format!("chmod -N {posix}"),
            #[cfg(any(windows, feature = "internals"))]
            Self::ProtectWindowsList => {
                format!(
                    r#"icacls {} /inheritance:r /grant:r "%USERNAME%":F"#,
                    Shell::Cmd.quote(path)
                )
            }
            #[cfg(any(windows, feature = "internals"))]
            Self::SetOwner => {
                format!(
                    r#"icacls {} /setowner "%USERNAME%""#,
                    Shell::Cmd.quote(path)
                )
            }
        };
        Remedy { command }
    }
}

/// Names are read here, not in the rule: the rule is decided as data on every host.
#[cfg(any(unix, feature = "internals"))]
fn account(uid: u32) -> String {
    #[cfg(unix)]
    {
        if let Some(name) = unix::account_name(uid) {
            return format!("`{name}` ({uid})");
        }
    }
    format!("`{uid}`")
}

pub(crate) enum Opening {
    /// The descriptor the facts were checked on: what is checked and what is read are one file.
    File(File),
    Absent,
    Refused(Insecurity),
}

pub(crate) fn open(path: &Path, options: &mut std::fs::OpenOptions) -> std::io::Result<Opening> {
    platform::open(path, options)
}

/// The facts are read from the descriptor, not the path: what is checked and what is read are one.
pub(crate) fn check(file: &File) -> std::io::Result<Option<Insecurity>> {
    platform::check(file)
}

/// A write bit lets another account delete a record, a silent un-pairing; a read bit takes nothing.
pub(crate) fn check_directory(dir: &Path) -> std::io::Result<Option<Insecurity>> {
    platform::check_dir(dir)
}

/// A product's storage root may legitimately be a link, so its target is judged instead.
fn check_following(path: &Path, object: Object) -> std::io::Result<Option<Insecurity>> {
    platform::check_following(path, object)
}

/// Which directory the rule is judging; the refusal names it accordingly.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DirectoryKind {
    StorageRoot,
    Temporary,
    Attachments,
}

/// The directory the rule judged — the storage root, the temporary directory or the attachments
/// directory — or the directory that holds it, and the message says which.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RootRefusal {
    path: PathBuf,
    holder: bool,
    reason: Insecurity,
    kind: DirectoryKind,
}

impl RootRefusal {
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    #[must_use]
    pub fn reason(&self) -> &Insecurity {
        &self.reason
    }

    #[must_use]
    pub fn remedy(&self) -> Option<Remedy> {
        self.reason.remedy(&self.path)
    }

    /// Whether trying the same operation again later, with nobody changing anything, may succeed,
    /// and the shortest relative wait the library knows.
    #[must_use]
    pub const fn retry(&self) -> Retry {
        self.reason.retry()
    }

    #[must_use]
    pub const fn person_can_help(&self) -> bool {
        self.reason.person_can_help()
    }

    pub(crate) fn new(
        path: PathBuf,
        holder: bool,
        reason: Insecurity,
        kind: DirectoryKind,
    ) -> Self {
        Self {
            path,
            holder,
            reason,
            kind,
        }
    }
}

impl fmt::Display for RootRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let what = match (self.holder, self.kind) {
            (false, DirectoryKind::StorageRoot) => "the storage root",
            (true, DirectoryKind::StorageRoot) => "the directory that holds the storage root",
            (false, DirectoryKind::Temporary) => "the temporary directory",
            (true, DirectoryKind::Temporary) => "the directory that holds the temporary directory",
            (false, DirectoryKind::Attachments) => "the attachments directory",
            (true, DirectoryKind::Attachments) => {
                "the directory that holds the attachments directory"
            }
        };
        write!(f, "{what} ")?;
        self.reason.write_finding(f, &self.path)
    }
}

impl std::error::Error for RootRefusal {}

/// A directory the crate relies on, after its one resolution and judgement.
pub(crate) enum ResolvedDirectory {
    Directory(PathBuf),
    Missing,
    Refused(RootRefusal),
}

/// Resolve a directory to its canonical path and judge it as `kind`: the directory itself as
/// [`Object::Directory`] and the directory that holds it as [`Object::Holder`], which accepts a
/// sticky directory and need not belong to this account. A product's directory may be a link, so
/// its target is judged and returned; the holder is the target's directory, because an account
/// that can replace an entry there can replace the directory. A path that does not exist or is not
/// a directory is [`ResolvedDirectory::Missing`], not a refusal.
pub(crate) fn resolve_judged(
    path: &Path,
    kind: DirectoryKind,
) -> std::io::Result<ResolvedDirectory> {
    if !path.is_dir() {
        return Ok(ResolvedDirectory::Missing);
    }
    let target = std::fs::canonicalize(path)?;
    if let Some(reason) = judged(&target, Object::Directory) {
        return Ok(ResolvedDirectory::Refused(RootRefusal::new(
            target.clone(),
            false,
            reason,
            kind,
        )));
    }
    if let Some(holder) = target.parent()
        && let Some(reason) = judged(holder, Object::Holder)
    {
        return Ok(ResolvedDirectory::Refused(RootRefusal::new(
            holder.to_owned(),
            true,
            reason,
            kind,
        )));
    }
    Ok(ResolvedDirectory::Directory(target))
}

/// A directory this process cannot inspect is refused: a list it cannot read may let another in.
fn judged(path: &Path, object: Object) -> Option<Insecurity> {
    match check_following(path, object) {
        Ok(reason) => reason,
        Err(error) => Some(Insecurity::of(&Cause::UnreadableAccess { error })),
    }
}

/// Unix asks for mode 0600 in the creating call; Windows gives a protected access list in the
/// creating call, because a file hardened afterwards is reachable through the inherited list in
/// between.
pub(crate) fn create_private_file(path: &Path) -> std::io::Result<File> {
    platform::create_file(path)
}

/// The counterpart: 0700 on unix, a protected access list on Windows, in the creating call.
pub(crate) fn create_private_directory(path: &Path) -> std::io::Result<()> {
    platform::create_directory(path)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Object {
    File,
    Directory,
    Holder,
}

/// Any group or other bit on a file is refused: a mode is a summary of many accounts, and the key
/// is one machine's. A directory is judged by what another account could *do* to it, not read, and
/// its owner must be able to read and search it.
/// `mode` includes the sticky bit (`0o1777`); the fact a refusal prints is `0o777`-masked.
#[must_use]
// The mask is the rule: group and other bits, and nothing else.
#[allow(clippy::verbose_bit_mask)]
#[cfg(any(unix, feature = "internals"))]
pub fn unix_refusal(mode: u32, owner: u32, me: u32, object: Object) -> Option<Insecurity> {
    let reachable = match object {
        Object::File => mode & 0o077 != 0,
        Object::Directory => mode & 0o022 != 0,
        Object::Holder => mode & 0o022 != 0 && mode & 0o1000 == 0,
    };
    let unusable = object != Object::File && mode & 0o500 != 0o500;
    if reachable {
        let bits = mode & 0o777;
        let cause = match object {
            Object::File => Cause::FileMode { bits },
            Object::Directory => Cause::DirectoryMode { bits },
            Object::Holder => Cause::HolderMode { bits },
        };
        return Some(Insecurity::of(&cause));
    }
    if unusable {
        return Some(Insecurity::of(&Cause::DirectoryUnreadable {
            bits: mode & 0o777,
        }));
    }
    if object != Object::Holder && owner != me {
        return Some(Insecurity::of(&Cause::ForeignOwner { owner, me }));
    }
    None
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg(any(target_os = "macos", feature = "internals"))]
pub struct Entry {
    pub allows: bool,
    pub owner: bool,
    /// A right that can change what the object holds: on a directory, create, remove or rename.
    pub writes: bool,
}

/// A deny entry only narrows access, and an allow entry naming this process's account is that
/// account's own right: any other allow is refused for a file, and for a directory only one that
/// grants write.
/// An entry the reader cannot attribute counts too: a refusal costs an operator one `chmod -N`.
#[must_use]
#[cfg(any(target_os = "macos", feature = "internals"))]
pub fn acl_refusal(entries: &[Entry], object: Object) -> Option<Insecurity> {
    let reaches = entries
        .iter()
        .any(|entry| entry.allows && !entry.owner && (object == Object::File || entry.writes));
    reaches.then(|| {
        Insecurity::of(&if object == Object::File {
            Cause::ExtendedEntry
        } else {
            Cause::ExtendedWrite
        })
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg(any(windows, feature = "internals"))]
pub enum Account {
    Owner,
    System,
    Administrators,
    Other(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg(any(windows, feature = "internals"))]
pub struct DaclEntry {
    /// An unparsed type is recorded as allowing: reading past it could hide a grant.
    pub allows: bool,
    /// An unparsed entry carries every right, since where its mask sits is what the reader does
    /// not know.
    pub mask: u32,
    pub account: Option<Account>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg(any(windows, feature = "internals"))]
pub struct Dacl {
    pub owner: Option<Account>,
    pub present: bool,
    pub protected: bool,
    pub entries: Vec<DaclEntry>,
}

/// The allowed entries are the owner, `SYSTEM` and `Administrators`: requiring literally one entry
/// would break the key file the first time a backup touched it, and teach operators to loosen the
/// check. The owner must be this process's account, because an owner may rewrite the list of what
/// it owns, except for [`Object::Holder`], which owes only that no other account may write in it.
/// A file refuses any allow entry for another account or unattributable and any inherited list; a
/// directory and a holder refuse only write rights, since a read right is not a refusal. Only an
/// inherited list carries a command: `/inheritance:r` alone can leave the owner nothing.
#[must_use]
#[cfg(any(windows, feature = "internals"))]
pub fn dacl_refusal(dacl: &Dacl, object: Object) -> Option<Insecurity> {
    let owner = match &dacl.owner {
        None => return Some(Insecurity::of(&Cause::NoOwner)),
        Some(Account::Owner) => None,
        Some(Account::System) => Some("SYSTEM".to_owned()),
        Some(Account::Administrators) => Some("Administrators".to_owned()),
        Some(Account::Other(name)) => Some(name.clone()),
    };
    if let Some(owner) = owner
        && object != Object::Holder
    {
        return Some(Insecurity::of(&Cause::ForeignWindowsOwner { owner }));
    }
    if !dacl.present {
        return Some(Insecurity::of(&Cause::NoAccessList));
    }
    let file = object == Object::File;
    // A file refuses every allow entry, a directory only one that grants write.
    let reaches = |entry: &DaclEntry| entry.allows && (file || entry.mask & WRITE_RIGHTS != 0);
    let allowed = |entry: &DaclEntry| {
        matches!(
            entry.account,
            Some(Account::Owner | Account::System | Account::Administrators)
        )
    };
    if !dacl.protected
        && (file
            || dacl
                .entries
                .iter()
                .any(|entry| reaches(entry) && !allowed(entry)))
    {
        // `/reset` alone can leave an empty list, so the repair grants the owner its entry too.
        return Some(Insecurity::of(&if file {
            Cause::InheritedList
        } else {
            Cause::InheritedWriteList
        }));
    }
    // A named stranger first: one `/remove:g` acts on it, which is more use than a neighbour.
    if let Some(name) = dacl
        .entries
        .iter()
        .filter(|entry| reaches(entry))
        .find_map(|entry| match &entry.account {
            Some(Account::Other(name)) => Some(name),
            _ => None,
        })
    {
        let name = name.clone();
        return Some(Insecurity::of(&if file {
            Cause::NamedStranger { name }
        } else {
            Cause::NamedStrangerWrite { name }
        }));
    }
    if dacl
        .entries
        .iter()
        .any(|entry| reaches(entry) && entry.account.is_none())
    {
        return Some(Insecurity::of(&if file {
            Cause::UnattributableEntry
        } else {
            Cause::UnattributableWriteEntry
        }));
    }
    None
}

/// Windows's own access rights, written out because [`dacl_refusal`] is decided as data on every
/// host and a host that is not Windows does not compile `windows-sys`. `FILE_WRITE_DATA` and
/// `FILE_APPEND_DATA` are also `FILE_ADD_FILE` and `FILE_ADD_SUBDIRECTORY` on a directory.
#[cfg(any(windows, feature = "internals"))]
const WRITE_RIGHTS: u32 = 0x0000_0002  // FILE_WRITE_DATA / FILE_ADD_FILE
    | 0x0000_0004 // FILE_APPEND_DATA / FILE_ADD_SUBDIRECTORY
    | 0x0000_0010 // FILE_WRITE_EA
    | 0x0000_0040 // FILE_DELETE_CHILD
    | 0x0000_0100 // FILE_WRITE_ATTRIBUTES
    | 0x0001_0000 // DELETE
    | 0x0004_0000 // WRITE_DAC
    | 0x0008_0000 // WRITE_OWNER
    | 0x1000_0000 // GENERIC_ALL
    | 0x4000_0000; // GENERIC_WRITE
