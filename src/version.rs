use std::fmt;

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
