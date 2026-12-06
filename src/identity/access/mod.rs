//! Who may reach the key file, and who may change what a directory holds.
//!
//! The rule is one sentence — nobody but the owner, and on Windows the two system
//! accounts a backup needs — but the facts that decide it come from three different
//! places: unix mode bits and ownership, a macOS extended access list, a Windows
//! DACL. Each platform reader gathers facts and a pure rule answers, so the decision
//! itself is compiled and witnessed on every host, and only the reading is bound to
//! its platform.
//!
//! The same module owns the rule for a directory, and the storage root is one: no
//! account but the owner may create, remove or rename anything inside it. A root
//! another account can write is a root where that account can delete the key — a new
//! identity, and every pair gone — or a record, which is a silent un-pairing. The
//! rule judges the root (`judge_root`) and the directory that holds it, and it is
//! the one `create_private_file` and `create_private_directory` carry into the
//! creating call itself, so nothing this crate creates is ever reachable by another
//! account for an instant.
//!
//! # What a refusal says
//!
//! A refusal is a [`crate::identity::KeyFileError`]. An insecure
//! file's message prints the path, then `is not private:`, then the fact, then, where
//! the rule appends one, a command with the same path, quoted for the shell that
//! platform's tool takes. The command is therefore runnable as printed, and names the
//! object the message is about.
//!
//! The rule appends a command only where one command, built from the path — and, on
//! Windows, `%USERNAME%` — restores exactly the state the rule requires of the fact
//! the message names: a unix mode, a Windows ownership fact — an owner that is not
//! this process's account, or no owner at all — the macOS extended entry and the
//! inherited Windows list. Every other cause has a repair that exists and is not
//! appended; the bullets below give one per cause — the link and the non-regular file
//! share one, because the repair is the same — and each says what its repair depends
//! on and why the rule does not append it. A bullet may still spell the repair out as a
//! command: it is not one the rule can build from the path and, on Windows, `%USERNAME%`
//! — it needs an argument the fact does not carry, such as the `*` form of the account a
//! Windows message names, or the account the product is meant to run as, which is the
//! operator's choice rather than this process's; or the repair is two calls where one
//! would not restore the state.
//!
//! The fact is what [`Insecurity`](crate::identity::access::Insecurity)'s `Display`
//! prints, and the command is built from the same path, so this table is the exact
//! text and not a paraphrase. `'<path>'` is a POSIX-quoted path and `"<path>"` a
//! `cmd.exe` one.
//!
//! An account is written as one token in every operator command. On Windows that
//! token is quoted, because `icacls` takes the account as one argument and a name may
//! hold a space, and every account but the one the product runs as is written by its
//! SID, in the platform's own SDDL spelling as `"*S-1-…"` — the `*` first inside the
//! quotes, which is how `icacls` takes a SID — so the token reads the same whatever the
//! display language; the account the product runs as is `%USERNAME%`, a cmd.exe
//! expansion of it, so the Windows commands are run in a command prompt of that
//! account. Where a command carries a permission suffix, it follows the account
//! outside the quotes, as `"*S-1-5-18":F` does. A SID comes from
//! `ConvertSidToStringSidW`, and the two built-in accounts are always `S-1-5-18` and
//! `S-1-5-32-544`; the message names those two `SYSTEM` and `Administrators`, and any
//! other account as the platform names it, or by its bare SID when the platform has no
//! name for it. On unix the token is a login name, which the message also gives with
//! the number the platform assigns it.
//!
//! `0644`, `nobody`, the account the product runs as and `Everyone` stand for the mode,
//! the accounts and the entry a message finds. Each of those is the platform's own —
//! `nobody` is 4294967294 on macOS and 65534 on Linux, a login's number is whatever that
//! machine gave it — so the table prints the shape and the platform fills it in.
//!
//! | Refusal | Platform | What it says | What it appends |
//! | --- | --- | --- | --- |
//! | `Mode`, file | unix | group or other permission bits are set (mode 0644) | `chmod 600 '<path>'` |
//! | `Mode`, directory | unix | group or other permission bits let another account write in it (mode 0775) | `chmod 700 '<path>'` |
//! | `Mode`, holder | unix | an account other than its owner may create, remove or rename what is inside it (mode 0777) | `chmod go-w '<path>'` |
//! | `Owner` | unix | it belongs to account `<owner>`, not to account `<me>`, each with the login name and number the platform reports | nothing; the hand-back is in the bullets below |
//! | `ForeignOwner` | Windows | it belongs to `Administrators`, which may rewrite the list | `icacls "<path>" /setowner "%USERNAME%"` |
//! | `Unowned` | Windows | it has no owner at all, so no account can be named as owning it | `icacls "<path>" /setowner "%USERNAME%"` |
//! | `Symlink` | unix, Windows | it is a symbolic link, which is never followed | nothing; the object is replaced, as the bullets below say |
//! | `NotRegular` | unix, Windows | it is not a regular file | nothing; the object is replaced, as the bullets below say |
//! | `AccessList`, macOS entry | macOS | extended access entries allow an account other than the owner | `chmod -N '<path>'` |
//! | `AccessList`, macOS write | macOS | extended access entries let an account other than the owner write in the directory | `chmod -N '<path>'` |
//! | `AccessList`, unreadable | unix, Windows | its access could not be read: `<the platform's error>` | nothing; the account that runs the product must be able to read it |
//! | `AccessList`, inherited | Windows | its access list is inherited from the directory | `icacls "<path>" /inheritance:r /grant:r "%USERNAME%":F` |
//! | `AccessList`, no list | Windows | it carries no access list at all, so every account is allowed | nothing; the bullets below give the two calls |
//! | `AccessList`, fourth account | Windows | it allows `Everyone`, which is not the owner, SYSTEM or Administrators | nothing; the bullets below give the call |
//! | `AccessList`, unattributable entry | Windows | it has an access entry this reader cannot attribute to an account, which may allow an account that is not the owner, SYSTEM or Administrators | nothing; the bullets below give the two calls |
//!
//! The four Windows access-list shapes and the two macOS ones each have their own fact.
//! A directory's list is judged by
//! [`dacl_writes_refusal`](crate::identity::access::dacl_writes_refusal) rather than by
//! [`dacl_refusal`](crate::identity::access::dacl_refusal), and a macOS directory by
//! [`acl_refusal`](crate::identity::access::acl_refusal) with the object it is judging, so both
//! speak the same shapes
//! with the write words: an inherited list that lets another account write in the directory
//! is refused with the same `icacls` call, a named account is refused only when its entry
//! carries write access, and an unattributable entry only when it does. A list that grants
//! another account read and nothing else is accepted there: reading takes no pair away.
//! A list the process cannot read at all is refused rather than accepted, by either rule: a
//! list it cannot see may be the one that lets another account in.
//! The repairs the rule does not append are given once below, each with what it
//! depends on:
//!
//! - `Owner`: `chown <account> '<path>'`, run by root, with the account the product
//!   runs as in place of `<account>`; `sudo chown "$(id -un)" '<path>'` does it when
//!   you are already that account and are not root. It is not appended because the
//!   fact names the account this process runs as, which may be root, and the account
//!   the product is meant to run as is the operator's choice.
//! - no list: `icacls "<path>" /reset`, then the protected list of the inherited row.
//!   Two calls, not one: `/reset` alone leaves the list inherited from the directory,
//!   which is refused as it stands.
//! - fourth account: `icacls "<path>" /remove:g "<account>"`, with that account's SID
//!   in place of `<account>`, written `"*S-1-…"` as above — `"*S-1-1-0"` for
//!   `Everyone`, the account the fact names. It is not appended because the message
//!   names one stranger and one `/remove:g` need not restore the state when the list
//!   names another, and because the token that reads the same in every display language
//!   is the SID, which the fact carries only when the platform has no name for it.
//! - unattributable entry: `icacls "<path>" /reset`, then the protected list of the
//!   inherited row. Two calls, because the entry names no account this reader can
//!   resolve — its type is one this reader does not parse, or its SID can be neither
//!   named nor spelled — so no command built from the path can take it away, and
//!   `/reset` alone leaves the inherited list, which is refused as it stands.
//! - link or non-regular file: the object at the path is removed, so the next create
//!   mints a key file where a regular file belongs. It is not appended because what is
//!   there is not the key, and deleting it is the operator's decision.
//!
//! A storage root is judged before anything is created in it, by `judge_root`, and
//! refused with [`RootRefusal`]: `the storage root <path> is not private: `, or
//! `the directory that holds the storage root <path> is not private: ` when the holder is
//! the one at fault, then the fact, then the command the fact has, where it has one. The
//! root is judged as a
//! [`Object::Directory`](crate::identity::access::Object) and the directory that holds it as an
//! [`Object::Holder`](crate::identity::access::Object), so
//! the mode, holder and access-list rows of the table above are the ones its message
//! can carry. A root that is a symbolic link is resolved first, because a product's
//! root may legitimately be a link and the target is the directory a key file is
//! created in. A refusal about the directory that holds the root names that directory,
//! because it is the one the command has to change; one about the root names the root as
//! it was given.
//!
//! A root that gives a *new key file* an access the file's own mode cannot override is
//! refused later, by the create itself, with the message of
//! `KeyFileError::RootNotPrivate`: `the storage root <root> gives a new key file an
//! access that is not private: `, then the same fact, then `; no key was written, and `
//! and one of three tails: `the directory is what has to change`, `the account the new
//! file belongs to is what has to change` when the ownership is the cause, or `the
//! ownership of the new file is what has to change` when there is no owner. Only two
//! causes have a command that message appends: a macOS entry and an inherited Windows
//! list, each with the same call the file's message carries. The other causes name what
//! has to change instead, because no single command built from the root restores the
//! state the rule requires of the fact: a mode is repaired by `chmod 600`, which on a
//! directory would strip the traverse bit — and the new key file's own mode is pinned
//! before it is read back, so a mode that reached past the owner came from the
//! filesystem under it, and what has to change is that. An owner is a fact about the
//! account a new file belongs to rather than about the directory's list, so no command
//! on the root changes it: what has to change is the account the product runs as, or the
//! filesystem that assigns the owner. An absent or unattributable list is repaired by
//! the two calls in the bullets above.
//!
//! A unix refusal about another account names two: the owner and the one the process
//! runs as, each as the platform spells it, and by number alone where it has no name
//! for that number. The Windows fact names the owning account alone, and the command
//! carries `%USERNAME%` for the account that runs the product.
//!
//! Refusing too much is the safe direction — a key file that only its owner can read
//! is accepted, and so is one that is stricter still. A directory is judged in a
//! different direction: what it must not have is a group or other *write* bit, because
//! a write bit is what lets another account create, remove or rename what is inside,
//! and what it must keep is the owner's read and search bits, because without them its
//! records cannot be listed at all. Reading by others is not a refusal: it takes no
//! pair away. So a directory is judged by
//! [`Object::Directory`](crate::identity::access::Object) rather than as a file,
//! and the directory that holds a storage root by
//! [`Object::Holder`](crate::identity::access::Object), which additionally
//! accepts a sticky directory: in a sticky directory only an entry's own owner may
//! remove or rename it, so a scratch root under `/tmp` (mode 1777) is safe to hold a
//! root. The allowance never reaches the root itself — another account could still
//! create an entry inside a sticky root. The holder also need not belong to the account
//! the machine runs as: a `/tmp` owned by root is the normal case, and what the holder
//! owes is that no other account may write in it, not that this account owns it.
//!
//! The rules — [`unix_refusal`](crate::identity::access::unix_refusal),
//! [`acl_refusal`](crate::identity::access::acl_refusal),
//! [`dacl_refusal`](crate::identity::access::dacl_refusal),
//! [`dacl_writes_refusal`](crate::identity::access::dacl_writes_refusal) and the plain
//! types they take — are public on purpose: the harness decides them as data on every
//! host, so a rule bound to a platform nothing here runs is still witnessed where it
//! can be. That exposure is part of this crate's surface, like `tls`'s refusal type.

use std::fmt;
use std::fs::File;
use std::path::{Path, PathBuf};

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

/// Why the key file is reachable by an account the rule does not allow.
///
/// The variants are per platform because the facts are: mode bits exist on unix,
/// access lists on macOS and Windows. A variant that only one reader can produce says
/// so in its own documentation; [`Self::Symlink`], [`Self::NotRegular`] and
/// [`Self::AccessList`] are produced by more than one. `Display` prints the fact
/// alone; the command that repairs it is built when the message is printed, because it
/// needs the path, and [`crate::identity::KeyFileError`] prints the two
/// together — the table in the module documentation is the exact wording of both.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Insecurity {
    /// Group or other permission bits let another account change the object: any group or
    /// other bit on a file, a group or other *write* bit on a directory, or a write bit on
    /// the directory that holds a storage root without the sticky bit. Unix only: a Windows
    /// file has no mode, and what makes it reachable there is reported as
    /// [`Self::AccessList`] or [`Self::ForeignOwner`].
    Mode {
        /// The permission bits that were found, `0o777`-masked (the sticky bit is not part of
        /// the fact).
        mode: u32,
        /// What was judged. A directory's rule also requires the owner's read and search
        /// bits, and its repair is `chmod 700` rather than `chmod 600`, which would strip
        /// the search bit; the directory that holds a storage root is repaired by removing
        /// its group and other write bits, which is what `chmod go-w` does.
        object: Object,
    },
    /// The file belongs to another account. Unix's spelling, reported with both
    /// accounts: the owner and this process's, each as its login name and number
    /// where the platform that prints the message has a name for it, and as the
    /// number alone where it does not. Its fact is
    /// `it belongs to account <owner>, not to account <me>`, with the platform's own
    /// names and numbers in place of the two.
    ///
    /// This rule speaks when the process can still open the file — as root, or
    /// through an access list — because otherwise the open itself is what refuses the
    /// key. No command is appended: the rule accepts one owner, the account the process
    /// runs as, so the repair is to hand the file back to the account the product is
    /// meant to run as and start it there, which is a command for that account rather
    /// than for a process the operator started as root.
    ///
    /// Windows reports the same fact as [`Self::ForeignOwner`], because the account
    /// there is a name rather than a number. The directory that holds a storage root is
    /// not judged by this fact: a holder owes only that no other account may write in it,
    /// so who owns it does not matter.
    Owner {
        /// The account that owns the file.
        owner: u32,
        /// The account this process runs as.
        me: u32,
    },
    /// The file belongs to another account. An owner may rewrite the access list of
    /// what it owns, so that account can open the key whatever the list says. This
    /// is Windows's spelling of the fact [`Self::Owner`] reports on unix, kept apart
    /// because the name it carries is what `icacls /setowner` takes.
    ///
    /// The fact names that account, and the command is
    /// `icacls "<path>" /setowner "%USERNAME%"`; `%USERNAME%` is the account the
    /// product runs as, so the repair is run in a cmd.exe prompt of that account. The
    /// directory that holds a storage root is not judged by this fact: a holder owes only
    /// that no other account may write in it, so who owns it does not matter.
    ForeignOwner {
        /// The owning account, as the platform names it.
        owner: String,
    },
    /// The file has no owner at all, so no account can be named as owning it — and
    /// an object nobody owns is an object whose access list is the only thing keeping
    /// it private. Windows only: its reader reports a null owner SID this way. The
    /// repair is the one [`Self::ForeignOwner`] uses: make the account the product runs
    /// as its owner. The list itself is judged on the next load, after the owner is
    /// repaired, so a file that is also unprotected reports that then rather than
    /// hiding it.
    Unowned,
    /// The path is a symbolic link. It is never followed: the link is somebody
    /// else's choice of file, and its target's permissions are not this file's.
    Symlink,
    /// The path is not a regular file.
    NotRegular,
    /// The platform's own access list grants access past the owner: a macOS extended
    /// allow entry, or a Windows DACL that is absent, inherited from the directory,
    /// names an account outside the owner, `SYSTEM` and `Administrators`, or carries
    /// an entry this reader cannot attribute to an account. A directory's list is judged
    /// by what it lets another account write, so there only a write grant is refused. A
    /// list the process cannot read at all is this shape too: nothing can be said about
    /// who it lets in, so it is refused rather than accepted.
    ///
    /// The four Windows shapes and the two macOS ones have different facts and different
    /// repairs, given in the module documentation; a list the process cannot read is a shape of
    /// its own on both platforms. `detail` is the fact and `remedy` is the one command the rule
    /// can emit for this cause, if any. The repair of every other shape is in the module
    /// documentation's bullets, and none of them is restated here.
    AccessList {
        /// What the list says, in the platform's own terms, as a predicate about
        /// the file or directory.
        detail: String,
        /// The command the rule can emit for this cause: only the macOS entry and an
        /// inherited Windows list have one, the other shapes' repairs being in the
        /// module documentation.
        remedy: Option<Remedy>,
    },
}

/// The one command that repairs an access-list refusal, on the platform that produced
/// it.
///
/// A command rather than a string because `icacls` takes the file first and `chmod`
/// last: the path is supplied when the message is printed, so the command an operator
/// reads names this file in the position its own tool requires.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Remedy {
    /// `chmod -N '<path>'`: removes every extended access entry from a macOS file, the
    /// entries that reach past its owner included.
    ClearExtendedEntries,
    /// `icacls "<path>" /inheritance:r /grant:r "%USERNAME%":F`: replaces a Windows
    /// list with a protected one granting the process's account full control, because
    /// removing inheritance alone can leave a list that grants that account nothing —
    /// empty, when every entry was inherited.
    ProtectWindowsList,
    /// `chmod go-w '<path>'`: removes the group and other write bits from the directory
    /// that holds a storage root. The root's own mode cannot repair it — the write bits
    /// are on the directory above — so this is a command of its own rather than the
    /// directory's `chmod 700`, which would also take away the holder's search bit and
    /// with it every account's way into the root.
    RemoveOthersWrite,
}

impl Remedy {
    /// The shell this command is written for: the one its own tool parses, not the
    /// one the host printing the message has.
    const fn shell(self) -> Shell {
        match self {
            Self::ClearExtendedEntries | Self::RemoveOthersWrite => Shell::Posix,
            Self::ProtectWindowsList => Shell::Cmd,
        }
    }

    /// The command, with `path` in the position the tool takes it.
    fn command(self, path: &Path) -> String {
        let path = self.shell().quote(path);
        match self {
            Self::ClearExtendedEntries => format!("chmod -N {path}"),
            Self::ProtectWindowsList => {
                format!(r#"icacls {path} /inheritance:r /grant:r "%USERNAME%":F"#)
            }
            Self::RemoveOthersWrite => format!("chmod go-w {path}"),
        }
    }
}

/// The shell a refusal's command is written for.
///
/// A Windows refusal is decided as data on every host (the rule is compiled and
/// witnessed everywhere), so the quoting follows the platform that produced the
/// refusal rather than the one that prints it: otherwise `icacls` would be handed a
/// single-quoted path on a unix host, which is not the command Windows prints.
#[derive(Clone, Copy)]
enum Shell {
    /// A POSIX shell: single quotes, with an embedded quote written `'\''`.
    Posix,
    /// `cmd.exe`: double quotes, which is what `icacls` expects around a path with
    /// spaces. A Windows path cannot contain a double quote.
    Cmd,
}

impl Shell {
    fn quote(self, path: &Path) -> String {
        let text = path.display().to_string();
        match self {
            Self::Posix => format!("'{}'", text.replace('\'', r"'\''")),
            Self::Cmd => format!("\"{text}\""),
        }
    }
}

impl Insecurity {
    /// Write the fact alone, without the remedy.
    ///
    /// A refusal about a storage root uses this: the object that has to change is the directory
    /// rather than the key file, and the directory is named in front of the fact. The message
    /// appends the command from [`Self::remedy`] where the fact has one, as a file's does.
    pub(crate) fn write_fact(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Mode { mode, object } => match object {
                Object::File => {
                    write!(
                        f,
                        "group or other permission bits are set (mode {mode:04o})"
                    )
                }
                Object::Directory => write!(
                    f,
                    "group or other permission bits let another account write in it \
                     (mode {mode:04o})"
                ),
                Object::Holder => write!(
                    f,
                    "an account other than its owner may create, remove or rename what is \
                     inside it (mode {mode:04o})"
                ),
            },
            Self::Owner { owner, me } => {
                write!(
                    f,
                    "it belongs to account {}, not to account {}",
                    account(*owner),
                    account(*me)
                )
            }
            Self::ForeignOwner { owner } => {
                write!(f, "it belongs to `{owner}`, which may rewrite the list")
            }
            Self::Unowned => {
                f.write_str("it has no owner at all, so no account can be named as owning it")
            }
            Self::Symlink => f.write_str("it is a symbolic link, which is never followed"),
            Self::NotRegular => f.write_str("it is not a regular file"),
            Self::AccessList { detail, .. } => f.write_str(detail),
        }
    }

    /// The command that fixes this refusal, where one does, for the file or directory
    /// at `path`.
    ///
    /// The quoting is the shell of the platform that produced the refusal, decided by
    /// the cause rather than by the host: `chmod` takes a POSIX argument and `icacls`
    /// a `cmd.exe` one on every host. The unix ownership cause has no command
    /// appended — the module documentation gives the form for the account the product
    /// runs as; on Windows the owner is a name, so `icacls /setowner` is the command.
    pub(crate) fn remedy(&self, path: &Path) -> Option<String> {
        match self {
            Self::Mode {
                object: Object::File,
                ..
            } => Some(format!("chmod 600 {}", Shell::Posix.quote(path))),
            Self::Mode {
                object: Object::Directory,
                ..
            } => Some(format!("chmod 700 {}", Shell::Posix.quote(path))),
            Self::Mode {
                object: Object::Holder,
                ..
            } => Some(Remedy::RemoveOthersWrite.command(path)),
            Self::ForeignOwner { .. } | Self::Unowned => Some(format!(
                r#"icacls {} /setowner "%USERNAME%""#,
                Shell::Cmd.quote(path)
            )),
            Self::AccessList {
                remedy: Some(remedy),
                ..
            } => Some(remedy.command(path)),
            Self::Owner { .. } | Self::Symlink | Self::NotRegular | Self::AccessList { .. } => None,
        }
    }
}

/// An account as a message names it: its login name and number when the platform
/// resolves the number, the number alone when it does not.
///
/// Names are read here rather than in the rule because the rule is decided as data
/// on every host, and a host that is not unix has no account directory to read.
fn account(uid: u32) -> String {
    #[cfg(unix)]
    {
        if let Some(name) = unix::account_name(uid) {
            return format!("`{name}` ({uid})");
        }
    }
    format!("`{uid}`")
}

/// The fact alone. [`crate::identity::KeyFileError`] prints the path and,
/// when the cause has one, the command: a command without the path it applies to is
/// not a command an operator can run.
impl fmt::Display for Insecurity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.write_fact(f)
    }
}

/// What opening the key file found.
pub(crate) enum Opening {
    /// The file is there, and this descriptor is what a key must be read from:
    /// the facts checked and the bytes read describe the same file.
    File(File),
    /// Nothing is at that path.
    Absent,
    /// Something is at that path that must not be read as a key.
    Refused(Insecurity),
}

/// Open a private file through the rule's descriptor: the caller says what the
/// descriptor is for, the rule says how it is opened — never through a link, and
/// never waiting on something that is not a regular file.
pub(crate) fn open(path: &Path, options: &mut std::fs::OpenOptions) -> std::io::Result<Opening> {
    #[cfg(unix)]
    {
        unix::open(path, options)
    }
    #[cfg(windows)]
    {
        windows::open(path, options)
    }
}

/// Check the open key file, and answer with the reason it is reachable by
/// an account the rule does not allow.
///
/// The facts are read from the descriptor, not from the path: what is checked and
/// what is read are then the same file, whatever a link or a rename did in
/// between.
pub(crate) fn check(file: &File) -> std::io::Result<Option<Insecurity>> {
    #[cfg(unix)]
    {
        unix::check(file)
    }
    #[cfg(windows)]
    {
        windows::check(file)
    }
}

/// Check a directory the crate owns — the peer-record and message directories — with the
/// directory rule.
///
/// On unix the mode, the owner and (on macOS) the extended list are read from a
/// descriptor opened without following a link; on Windows the directory's access
/// list and owner are read from a handle opened for a directory, with the Windows
/// allowed set included. What is refused is a group or other write bit, or a Windows
/// list that lets another account write: such a directory lets that account delete a
/// record, which is a silent un-pairing. A symbolic link is refused as a link, because
/// a directory this crate creates must be the directory it thinks it is.
pub(crate) fn check_directory(dir: &Path) -> std::io::Result<Option<Insecurity>> {
    #[cfg(unix)]
    {
        unix::check_dir(dir)
    }
    #[cfg(windows)]
    {
        windows::check_dir(dir)
    }
}

/// Check a directory the caller names, following a symbolic link to its target.
///
/// This is [`check_directory`]'s rule without the link refusal: a product's storage root
/// may legitimately be a link, so the target is what is judged. `object` says which
/// directory rule applies — [`Object::Directory`] for the root itself,
/// [`Object::Holder`] for the directory that holds it.
fn check_following(path: &Path, object: Object) -> std::io::Result<Option<Insecurity>> {
    #[cfg(unix)]
    {
        unix::check_following(path, object)
    }
    #[cfg(windows)]
    {
        windows::check_following(path, object)
    }
}

/// The storage root — or the directory that holds it — is one an account other than the owner
/// can write in, or, for the root itself, one that does not belong to the account the machine
/// runs as.
///
/// `path` is the directory the fact is about — the storage root as it was given, or the
/// directory that holds it — and `object` says which of the two it is, so the message points at
/// the right one. The message names the path, so the command the fact has is one an operator can
/// run as printed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RootRefusal {
    /// The directory the refusal is about.
    pub path: PathBuf,
    /// Which directory it is: the storage root ([`Object::Directory`]) or the directory that
    /// holds it ([`Object::Holder`]).
    pub object: Object,
    /// What is wrong with it.
    pub reason: Insecurity,
}

impl fmt::Display for RootRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let what = match self.object {
            Object::Holder => "the directory that holds the storage root",
            _ => "the storage root",
        };
        write!(
            f,
            "{what} {} is not private: {}",
            self.path.display(),
            self.reason
        )?;
        match self.reason.remedy(&self.path) {
            Some(command) => write!(f, "; {command}"),
            None => Ok(()),
        }
    }
}

impl std::error::Error for RootRefusal {}

/// Judge the storage root, and the directory that holds it, before anything is created in
/// either.
///
/// The rule is [`unix_refusal`]'s, or [`dacl_writes_refusal`]'s on Windows: no account but
/// the owner may create, remove or rename anything inside, and the owner must be the
/// account this process runs as. A root another account can write is a root where that
/// account can delete the key — a new identity, and every pair gone — or a record, which is
/// a silent un-pairing. Being readable by others is not a refusal.
///
/// The root is judged as [`Object::Directory`] and the directory that holds it as
/// [`Object::Holder`], which accepts a sticky directory and does not require the holder to
/// belong to this account: a scratch root under `/tmp` is held by a directory another account can
/// write in but not take an entry out of, and is owned by root.
///
/// A product's root may legitimately be a symbolic link, so the root is resolved first and
/// the target is judged. The directory that holds the root is the target's directory: an account
/// that can create, remove or rename an entry there can replace the root itself — with a directory
/// of its own, or with nothing — so the holder is judged as well. A directory this crate creates is
/// judged by [`check_directory`] instead, which refuses a link.
///
/// A root that does not exist, or is not a directory, is not a refusal about access: it is
/// `KeyFileError::RootMissing`, and the caller that needs the root reports it. A directory this
/// process cannot inspect is a refusal, as [`check_directory`] answers one: nothing can be said
/// about who it lets in.
///
/// # Errors
///
/// [`RootRefusal`] naming the directory and the fact.
pub(crate) fn judge_root(root: &Path) -> Result<(), RootRefusal> {
    // Resolved first: a link is somebody's choice of directory, and the target is what is judged.
    let Ok(target) = std::fs::canonicalize(root) else {
        return Ok(());
    };
    if !target.is_dir() {
        return Ok(());
    }
    if let Some(reason) = judged(&target, Object::Directory) {
        return Err(RootRefusal {
            path: root.to_owned(),
            object: Object::Directory,
            reason,
        });
    }
    if let Some(holder) = target.parent()
        && let Some(reason) = judged(holder, Object::Holder)
    {
        return Err(RootRefusal {
            path: holder.to_owned(),
            object: Object::Holder,
            reason,
        });
    }
    Ok(())
}

/// The refusal for the directory at `path` judged as `object`, or `None` when it passes.
///
/// A directory this process cannot inspect is refused rather than accepted: a list it cannot read
/// may be the one that lets another account in, and [`check_directory`] answers the same way about
/// the directories this crate creates.
fn judged(path: &Path, object: Object) -> Option<Insecurity> {
    match check_following(path, object) {
        Ok(reason) => reason,
        Err(error) => Some(Insecurity::AccessList {
            detail: format!("its access could not be read: {error}"),
            remedy: None,
        }),
    }
}

/// Create a file with the rule's protection already on it, from its first instant.
///
/// This is the one way this crate creates a file. Unix asks for mode 0600 in the creating
/// call and pins it on the descriptor again; Windows creates the file with a protected
/// access list naming the owner, `SYSTEM` and `Administrators` in the creating call itself,
/// because a file created with the directory's inherited list and hardened afterwards is
/// reachable by whatever that list allows in between — the window a fourth account reads
/// the seed through. The caller checks what was created with [`check`], which is the rule's
/// own verdict on it.
///
/// # Errors
///
/// The operating system's refusal, or an error reading the account the file belongs to.
pub(crate) fn create_private_file(path: &Path) -> std::io::Result<File> {
    #[cfg(unix)]
    {
        unix::create_file(path)
    }
    #[cfg(windows)]
    {
        windows::create_file(path)
    }
}

/// Create a directory with the rule's protection already on it, from its first instant.
///
/// The directory counterpart of [`create_private_file`]: mode 0700 in the creating call on
/// unix, and a protected access list in the creating call on Windows. The caller checks it
/// with [`check_directory`], which would otherwise refuse what a fresh directory inherits.
///
/// # Errors
///
/// The operating system's refusal, or an error reading the account the directory belongs to.
pub(crate) fn create_private_directory(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        unix::create_directory(path)
    }
    #[cfg(windows)]
    {
        windows::create_directory(path)
    }
}

/// What the rule is judging.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Object {
    /// A file: owner read and write, nothing for group or other.
    File,
    /// A directory this crate keeps records in, or a storage root: no group or other write
    /// bit, and the owner's read and search bits. The search bit is required as well as the
    /// read bit, because a directory without it cannot be listed or traversed even by its
    /// owner. Reading by others is not a refusal.
    Directory,
    /// The directory that holds a storage root. The rule is a directory's, with two
    /// allowances: a sticky directory is accepted, because only an entry's own owner may
    /// remove or rename it there, and the holder need not belong to this account, because
    /// what it owes is that no other account may write in it. The allowance never reaches
    /// the root itself, which is [`Self::Directory`]: another account can still create an
    /// entry inside a sticky root.
    Holder,
}

/// Whether unix mode bits and ownership keep the object to its owner.
///
/// For a file, owner read and write is the intended state; owner-only execute or a
/// read-only file is stricter and accepted, and any group or other bit is refused: a mode
/// is a summary of many accounts, and the key is one machine's.
///
/// A directory is judged by what another account could *do* to it, not by what it could
/// read: a group or other write bit lets that account create, remove or rename an entry,
/// which deletes a record or replaces the key, while a read bit takes nothing away. The
/// owner must also be able to read and search it, or the records inside cannot be listed
/// at all. The directory that holds a storage root is the same rule with the sticky bit
/// accepted and its ownership ignored, since in a sticky directory only an entry's own
/// owner may remove or rename it — a scratch root under `/tmp` is exactly that, and `/tmp`
/// belongs to root.
///
/// An object that belongs to another account is [`Insecurity::Owner`], which names
/// both accounts when the platform printing the message can resolve them. The one
/// exception is the directory that holds a storage root ([`Object::Holder`]): it owes
/// only that no other account may write in it, since the root inside is what the
/// machine has to keep, so who owns the holder does not matter.
///
/// This rule takes numbers because it is decided as data on every host; the login names are
/// added by the message, where this host can read them.
///
/// `mode` is the object's permission bits including the sticky bit (`0o1777`), which the
/// holder's rule reads; the fact a refusal prints is `0o777`-masked.
#[must_use]
// The mask is the rule: group and other bits, and nothing else.
#[allow(clippy::verbose_bit_mask)]
pub fn unix_refusal(mode: u32, owner: u32, me: u32, object: Object) -> Option<Insecurity> {
    let reachable = match object {
        Object::File => mode & 0o077 != 0,
        Object::Directory => mode & 0o022 != 0,
        // Sticky: the write bits let another account create an entry, but only the entry's
        // own owner may remove or rename one, so the root itself cannot be taken away.
        Object::Holder => mode & 0o022 != 0 && mode & 0o1000 == 0,
    };
    // Owner read and search: without both, `read_dir` fails even for the owner.
    let unusable = object != Object::File && mode & 0o500 != 0o500;
    if reachable || unusable {
        return Some(Insecurity::Mode {
            mode: mode & 0o777,
            object,
        });
    }
    if object != Object::Holder && owner != me {
        return Some(Insecurity::Owner { owner, me });
    }
    None
}

/// One entry of a macOS extended access list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Whether the entry allows or denies.
    pub allows: bool,
    /// Whether the entry names the account this process runs as.
    pub owner: bool,
    /// Whether the entry grants a right that can change what the object holds: on a directory,
    /// create, remove or rename an entry, or rewrite the list that decides both.
    pub writes: bool,
}

/// Whether an extended access list keeps the object to its owner.
///
/// A deny entry only narrows access and is accepted. An allow entry that names the
/// account this process runs as is that account's own right and is accepted. Any
/// other allow entry is refused for a file: the reader maps an entry's UUID to a directory
/// account and compares it with the effective account, so an entry naming a
/// different account counts, and so does one it cannot attribute — an entry with no
/// qualifier, or one whose UUID the mapping does not know — since a refusal here costs
/// an operator one `chmod -N`.
///
/// A directory is judged by what another account could *do* to it, as [`unix_refusal`] and
/// [`dacl_writes_refusal`] judge one: only an allow entry that grants write is refused, because
/// reading what is inside takes no pair away. [`Object::Holder`] is judged the same way.
///
/// The remedy it reports is macOS's, and this rule is decided on every host as
/// data; only the macOS reader feeds it in production, so no other host's message
/// ever advises `chmod -N` about a file.
#[must_use]
pub fn acl_refusal(entries: &[Entry], object: Object) -> Option<Insecurity> {
    let reaches = entries
        .iter()
        .any(|entry| entry.allows && !entry.owner && (object == Object::File || entry.writes));
    reaches.then(|| Insecurity::AccessList {
        detail: match object {
            Object::File => "extended access entries allow an account other than the owner",
            _ => {
                "extended access entries let an account other than the owner write in the directory"
            }
        }
        .to_owned(),
        remedy: Some(Remedy::ClearExtendedEntries),
    })
}

/// An account a Windows DACL names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Account {
    /// The account this process runs as. As a file's owner it is the only ownership
    /// accepted; as an entry, a permission the product already has.
    Owner,
    /// `NT AUTHORITY\SYSTEM`.
    System,
    /// `BUILTIN\Administrators`.
    Administrators,
    /// Any other account, as the platform printed it: its name when the platform has
    /// one, or its SID in `S-1-…` form when it has none — a spelling the platform
    /// produces, and which `icacls` takes with a leading `*`.
    Other(String),
}

/// One entry of a Windows DACL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DaclEntry {
    /// Whether the entry allows or denies. An entry whose type the reader does not
    /// parse is recorded as allowing, because reading past it would be the one way a
    /// grant could be hidden.
    pub allows: bool,
    /// The access rights the entry grants or denies, as the platform's access mask: the
    /// `FILE_*` and `GENERIC_*` rights, which say whether the entry carries write access.
    /// An entry whose type the reader does not parse carries every right, since where its
    /// mask sits is exactly what this reader does not know.
    pub mask: u32,
    /// The account the entry names, or `None` when the reader cannot attribute it: its
    /// type is one this reader does not parse, or its SID can be neither named nor
    /// spelled, so no account can be named.
    pub account: Option<Account>,
}

/// A Windows DACL as the platform reader found it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dacl {
    /// The account the object belongs to, which may rewrite the list whatever it
    /// says, or `None` when the object has no owner at all.
    pub owner: Option<Account>,
    /// `false` when the object carries no DACL at all, which grants everything to
    /// everyone.
    pub present: bool,
    /// Whether inheritance from the parent directory is switched off.
    pub protected: bool,
    /// The entries, in the order the object lists them.
    pub entries: Vec<DaclEntry>,
}

/// Whether a DACL keeps the file to the owner and the two accounts a backup needs.
///
/// The allowed *entries* are the owner, `SYSTEM` and `Administrators`: enforcing
/// that a real installation lists literally one entry would break the key file the
/// first time a backup or an antivirus tool touched it, and would teach operators to
/// loosen the check instead of keeping it. Anything else — an absent or inherited
/// list, a fourth account, or an entry this reader cannot attribute to an account — is
/// a refusal.
///
/// The *owner* must be the account the product runs as, which is a different
/// question from the entries: an owner may rewrite the list of what it owns, so a key
/// file owned by an administrator or by `SYSTEM` is a key that account can read by
/// changing permissions. The Windows writer gives a new key file this process's
/// account as owner, so first creation works whatever token created it; a backup or a
/// restore that changes the owner afterwards is refused as
/// [`Insecurity::ForeignOwner`], and one that leaves the file with no owner at all as
/// [`Insecurity::Unowned`], rather than accepted as a file another account may open.
///
/// A refusal carries the command the rule emits for it, and only an inherited list has
/// one: `icacls "<path>" /inheritance:r /grant:r "%USERNAME%":F` protects the file and
/// grants it back to the account running the product in one call — removing inheritance
/// alone can leave a list that grants that account nothing, empty when every entry was
/// inherited. The absent list, a fourth
/// account and an unattributable entry carry none; the module documentation gives the
/// repair of each, and none of them is a command the path and this process's account
/// are enough to build.
#[must_use]
pub fn dacl_refusal(dacl: &Dacl) -> Option<Insecurity> {
    let list = |detail: &str, remedy: Option<Remedy>| Insecurity::AccessList {
        detail: detail.to_owned(),
        remedy,
    };
    let owner = match &dacl.owner {
        None => return Some(Insecurity::Unowned),
        Some(Account::Owner) => None,
        Some(Account::System) => Some("SYSTEM".to_owned()),
        Some(Account::Administrators) => Some("Administrators".to_owned()),
        Some(Account::Other(name)) => Some(name.clone()),
    };
    if let Some(owner) = owner {
        return Some(Insecurity::ForeignOwner { owner });
    }
    if !dacl.present {
        return Some(list(
            "it carries no access list at all, so every account is allowed",
            None,
        ));
    }
    if !dacl.protected {
        // Removing inheritance alone can leave an empty list: the rule accepts it, but
        // it grants the owner nothing, so the repair writes the owner's entry in the
        // same call.
        return Some(list(
            "its access list is inherited from the directory",
            Some(Remedy::ProtectWindowsList),
        ));
    }
    // A named stranger first: it is the shape an operator can act on with a single
    // `/remove:g`, and naming it is more useful than reporting an entry beside it.
    if let Some(name) = dacl
        .entries
        .iter()
        .filter(|entry| entry.allows)
        .find_map(|entry| match &entry.account {
            Some(Account::Other(name)) => Some(name),
            _ => None,
        })
    {
        return Some(list(
            &format!("it allows `{name}`, which is not the owner, SYSTEM or Administrators"),
            None,
        ));
    }
    if dacl
        .entries
        .iter()
        .any(|entry| entry.allows && entry.account.is_none())
    {
        return Some(list(
            "it has an access entry this reader cannot attribute to an account, which may allow \
             an account that is not the owner, SYSTEM or Administrators",
            None,
        ));
    }
    None
}

/// The access rights that let an account change what a directory holds: create an entry,
/// remove or rename one, or change the list that decides both.
///
/// The numbers are Windows's own access rights, written out rather than taken from
/// `windows-sys`, because [`dacl_writes_refusal`] is decided as data on every host and a
/// host that is not Windows does not compile that crate. `FILE_WRITE_DATA` and
/// `FILE_APPEND_DATA` are also `FILE_ADD_FILE` and `FILE_ADD_SUBDIRECTORY`, which is what
/// they mean on a directory.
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

/// Whether a DACL keeps the accounts that may write in a directory to the owner and the two
/// accounts a backup needs.
///
/// A directory is judged by a different rule from a file, and the difference is the point:
/// another account that can *read* what is inside is not a refusal — a record is this
/// machine's, but a directory readable by others is not a directory another account can
/// delete a pair from — while a write right is exactly that power. So what is refused is:
///
/// - an absent list, which allows every account everything;
/// - a list still inherited from the parent when it grants write past the owner, `SYSTEM`
///   and `Administrators` — an inherited list that grants nobody write is not refused,
///   because the rule is about what another account can do;
/// - any allow entry for another account that carries write access, and any allow entry
///   this reader cannot attribute that carries it.
///
/// The owner must still be the account this process runs as, for the reason the file's rule
/// gives: an owner may rewrite the list of what it owns. The one exception is the directory
/// that holds a storage root ([`Object::Holder`]): it owes only that no other account may write
/// in it, since the root inside is what the machine has to keep, not the holder.
///
/// A refusal carries the command the rule emits for it, and only an inherited list has one:
/// `icacls "<path>" /inheritance:r /grant:r "%USERNAME%":F`, the same call the file's
/// inherited-list refusal carries. The other shapes carry none, and the module
/// documentation gives the repair of each.
#[must_use]
pub fn dacl_writes_refusal(object: Object, dacl: &Dacl) -> Option<Insecurity> {
    let list = |detail: &str, remedy: Option<Remedy>| Insecurity::AccessList {
        detail: detail.to_owned(),
        remedy,
    };
    let owner = match &dacl.owner {
        None => return Some(Insecurity::Unowned),
        Some(Account::Owner) => None,
        Some(Account::System) => Some("SYSTEM".to_owned()),
        Some(Account::Administrators) => Some("Administrators".to_owned()),
        Some(Account::Other(name)) => Some(name.clone()),
    };
    // A holder owes only that no other account may write in it; the root inside is what the
    // machine has to keep, so who owns the holder does not matter.
    if let Some(owner) = owner
        && object != Object::Holder
    {
        return Some(Insecurity::ForeignOwner { owner });
    }
    if !dacl.present {
        return Some(list(
            "it carries no access list at all, so every account is allowed",
            None,
        ));
    }
    let writes = |entry: &DaclEntry| entry.allows && entry.mask & WRITE_RIGHTS != 0;
    let allowed = |entry: &DaclEntry| {
        matches!(
            entry.account,
            Some(Account::Owner | Account::System | Account::Administrators)
        )
    };
    if !dacl.protected
        && dacl
            .entries
            .iter()
            .filter(|entry| writes(entry))
            .any(|entry| !allowed(entry))
    {
        return Some(list(
            "its access list is inherited from the directory and lets an account other than the \
             owner, SYSTEM or Administrators write in it",
            Some(Remedy::ProtectWindowsList),
        ));
    }
    // A named stranger first: it is the shape an operator can act on with a single
    // `/remove:g`, and naming it is more useful than reporting an entry beside it.
    if let Some(name) = dacl
        .entries
        .iter()
        .filter(|entry| writes(entry))
        .find_map(|entry| match &entry.account {
            Some(Account::Other(name)) => Some(name),
            _ => None,
        })
    {
        return Some(list(
            &format!(
                "it allows `{name}`, which is not the owner, SYSTEM or Administrators, to write \
                 in it"
            ),
            None,
        ));
    }
    if dacl
        .entries
        .iter()
        .any(|entry| writes(entry) && entry.account.is_none())
    {
        return Some(list(
            "it has an access entry this reader cannot attribute to an account, which may let an \
             account that is not the owner, SYSTEM or Administrators write in it",
            None,
        ));
    }
    None
}
