//! The one wording of a protocol version disagreement.

use std::fmt;

/// Write the disagreement: `protocol` names which protocol refused, `spoken` and `theirs` are the
/// two numbers, and `remedy` is the act that mends it.
pub(crate) fn disagreement(
    f: &mut fmt::Formatter<'_>,
    protocol: &str,
    spoken: u8,
    theirs: u8,
    remedy: &str,
) -> fmt::Result {
    write!(
        f,
        "version {theirs} of the {protocol} protocol and this machine speaks {spoken}: there is no \
         negotiation, so {remedy}"
    )
}
