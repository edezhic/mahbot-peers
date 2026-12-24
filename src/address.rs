//! The address codec shared by the record, the ceremony payload, the coordination candidates and
//! the beacon wire: `[family][address][port]`, family 0 "no address", 4 IPv4, 6 IPv6, the port
//! big-endian, and an IPv6 address with its flow info and scope id.
//!
//! Two independently versioned protocols carry these bytes (the peer protocol and the beacon's), so
//! a change to the format touches both `PROTOCOL_VERSION` constants.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

pub(crate) fn encode(bytes: &mut Vec<u8>, address: Option<SocketAddr>) {
    match address {
        None => bytes.push(0),
        Some(SocketAddr::V4(v4)) => {
            bytes.push(4);
            bytes.extend_from_slice(&v4.ip().octets());
            bytes.extend_from_slice(&v4.port().to_be_bytes());
        }
        Some(SocketAddr::V6(v6)) => {
            bytes.push(6);
            bytes.extend_from_slice(&v6.ip().octets());
            bytes.extend_from_slice(&v6.port().to_be_bytes());
            // A link-local address is meaningless without its scope, so both extra fields travel.
            bytes.extend_from_slice(&v6.flowinfo().to_be_bytes());
            bytes.extend_from_slice(&v6.scope_id().to_be_bytes());
        }
    }
}

pub(crate) fn decode(bytes: &[u8]) -> Option<(Option<SocketAddr>, &[u8])> {
    let (&family, rest) = bytes.split_first()?;
    match family {
        0 => Some((None, rest)),
        4 => {
            let (field, rest) = rest.split_first_chunk::<6>()?;
            let address = SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::new(field[0], field[1], field[2], field[3]),
                u16::from_be_bytes([field[4], field[5]]),
            ));
            Some((Some(address), rest))
        }
        6 => {
            let (field, rest) = rest.split_first_chunk::<26>()?;
            let octets: [u8; 16] = field[..16].try_into().ok()?;
            let address = SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::from(octets),
                u16::from_be_bytes([field[16], field[17]]),
                u32::from_be_bytes([field[18], field[19], field[20], field[21]]),
                u32::from_be_bytes([field[22], field[23], field[24], field[25]]),
            ));
            Some((Some(address), rest))
        }
        _ => None,
    }
}

pub(crate) fn distinct(front: impl IntoIterator<Item = SocketAddr>, cap: usize) -> Vec<SocketAddr> {
    let mut addresses: Vec<SocketAddr> = Vec::with_capacity(cap);
    for address in front {
        if addresses.len() >= cap {
            break;
        }
        if !addresses.contains(&address) {
            addresses.push(address);
        }
    }
    addresses
}
