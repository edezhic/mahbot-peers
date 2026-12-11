//! The one clock the peer layer reads, supplied by the caller: the library reads no clock of its
//! own.

use crate::peer::record::Timestamp;

pub trait Moment: Send + Sync {
    fn now(&self) -> Timestamp;
}
