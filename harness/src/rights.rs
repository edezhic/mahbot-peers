//! The rig's product rights: the names a product declares, the operations each guards, and the
//! standard mapping every case starts from.
//!
//! The library grants nothing by itself, so a case that needs a right grants it explicitly under
//! one of these names, as a product would.

use mahbot_peers::peer::{Operation, RightName, RightsConfig};

pub const WRITE: &str = "write to me";
pub const TAKE_FILES: &str = "take files from me";
pub const WORK: &str = "work on me";
pub const PUT_FILES: &str = "put files on me";

/// A right name the rig uses; every name here is printable ASCII and short enough for the wire.
#[must_use]
pub fn named(text: &str) -> RightName {
    RightName::new(text).expect("a right name the rig uses is valid")
}

#[must_use]
pub fn write() -> RightName {
    named(WRITE)
}

#[must_use]
pub fn take_files() -> RightName {
    named(TAKE_FILES)
}

#[must_use]
pub fn work() -> RightName {
    named(WORK)
}

#[must_use]
pub fn put_files() -> RightName {
    named(PUT_FILES)
}

/// The standard product configuration: all four rights declared, every guarded operation mapped,
/// and a byte stream opened under `take files from me`.
#[must_use]
pub fn standard() -> RightsConfig {
    mapped(Some(write()))
}

/// The standard configuration with no mapping for receiving a message's attachments.
#[must_use]
pub fn without_receive_attachments() -> RightsConfig {
    mapped(None)
}

fn mapped(attachments: Option<RightName>) -> RightsConfig {
    let mut config = RightsConfig::new()
        .right(write())
        .right(take_files())
        .right(work())
        .right(put_files())
        .operation(Operation::ReceiveMessage, write())
        .operation(Operation::RunAction, work())
        .operation(Operation::ListFolderNames, take_files())
        .operation(Operation::ListFolder, take_files())
        .operation(Operation::ReadFile, take_files())
        .operation(Operation::FetchFile, take_files())
        .operation(Operation::WriteFile, put_files())
        .operation(Operation::ReplaceFile, put_files())
        .operation(Operation::DeleteFile, put_files())
        .operation(Operation::RenameFile, put_files())
        .operation(Operation::OpenStream, take_files());
    if let Some(right) = attachments {
        config = config.operation(Operation::ReceiveAttachments, right);
    }
    config
}

/// The standard configuration with byte streams opened under `right` instead of `take files from
/// me`.
#[must_use]
pub fn with_open_stream(right: RightName) -> RightsConfig {
    standard().operation(Operation::OpenStream, right)
}

/// The operation a question about `right` exercises when the case does not address one folder
/// call in particular.
pub fn operation_for(right: &RightName) -> Result<Operation, String> {
    if *right == write() {
        Ok(Operation::ReceiveMessage)
    } else if *right == work() {
        Ok(Operation::RunAction)
    } else if *right == take_files() {
        Ok(Operation::ListFolder)
    } else if *right == put_files() {
        Ok(Operation::WriteFile)
    } else {
        Err(format!("the rig maps no operation to `{right}`"))
    }
}
