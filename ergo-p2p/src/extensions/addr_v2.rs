//! Typed peer discovery endpoints. The codec checks representations only.
//! A caller still applies its reachability, privacy and dial policy.

use std::fmt;
use std::net::SocketAddr;
use std::str::FromStr;

use data_encoding::{BASE32_NOPAD_NOCASE, HEXLOWER};
use sha3::{Digest, Sha3_256};

use super::{tagged, ExtensionError, ExtensionMessage, GET, TAGGED_PREFIX};
use ExtensionError::{InvalidAddresses, InvalidTag};

pub const ADDR_V2: [u8; 2] = [8, 1];
pub const MAX_ADDR_V2: usize = 32;
pub const MAX_ADDR_V2_PAYLOAD: usize = TAGGED_PREFIX + 1 + MAX_ADDR_V2 * (1 + 1 + 32 + 2);
const REPLY: u8 = 1;
const IPV4: u8 = 1;
const IPV6: u8 = 2;
const TOR_V3: u8 = 4;
const I2P: u8 = 5;
const RETICULUM: u8 = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PeerAddress {
    Ip(SocketAddr),
    TorV3([u8; 32], u16),
    I2p([u8; 32]),
    Reticulum([u8; 16]),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid peer endpoint")]
pub struct InvalidPeerAddress;

impl PeerAddress {
    /// A single endpoint must have an unambiguous wire representation.
    pub fn is_valid(&self) -> bool {
        match self {
            Self::Ip(SocketAddr::V4(addr)) => addr.port() != 0,
            Self::Ip(SocketAddr::V6(addr)) => {
                addr.port() != 0
                    && addr.scope_id() == 0
                    && addr.flowinfo() == 0
                    && addr.ip().to_ipv4_mapped().is_none()
            }
            Self::TorV3(key, port) => *port != 0 && *key != [0; 32],
            Self::I2p(hash) => *hash != [0; 32],
            Self::Reticulum(hash) => *hash != [0; 16],
        }
    }

    fn write_to(&self, out: &mut Vec<u8>) {
        let mut put = |network: u8, data: &[u8], port: u16| {
            out.extend_from_slice(&[network, data.len() as u8]);
            out.extend_from_slice(data);
            out.extend_from_slice(&port.to_be_bytes());
        };
        match self {
            Self::Ip(SocketAddr::V4(addr)) => put(IPV4, &addr.ip().octets(), addr.port()),
            Self::Ip(SocketAddr::V6(addr)) => put(IPV6, &addr.ip().octets(), addr.port()),
            Self::TorV3(key, port) => put(TOR_V3, key, *port),
            Self::I2p(hash) => put(I2P, hash, 0),
            Self::Reticulum(hash) => put(RETICULUM, hash, 0),
        }
    }

    fn from_fields(network: u8, data: &[u8], port: u16) -> Result<Self, ExtensionError> {
        fn exact<const N: usize>(data: &[u8]) -> Result<[u8; N], ExtensionError> {
            data.try_into().map_err(|_| InvalidAddresses)
        }
        Ok(match network {
            IPV4 => Self::Ip(SocketAddr::from((exact::<4>(data)?, port))),
            IPV6 => Self::Ip(SocketAddr::from((exact::<16>(data)?, port))),
            TOR_V3 => Self::TorV3(exact(data)?, port),
            I2P if port == 0 => Self::I2p(exact(data)?),
            RETICULUM if port == 0 => Self::Reticulum(exact(data)?),
            _ => return Err(InvalidAddresses),
        })
    }
}

// An onion v3 hostname encodes the public key, two checksum octets and
// version 3. The wire entry needs only the public key and service port.
fn onion_bytes(key: &[u8; 32]) -> [u8; 35] {
    let checksum = Sha3_256::new()
        .chain_update(b".onion checksum")
        .chain_update(key)
        .chain_update([3])
        .finalize();
    let mut bytes = [0; 35];
    bytes[..32].copy_from_slice(key);
    bytes[32..34].copy_from_slice(&checksum[..2]);
    bytes[34] = 3;
    bytes
}

impl fmt::Display for PeerAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let base32 = |bytes: &[u8]| BASE32_NOPAD_NOCASE.encode(bytes).to_ascii_lowercase();
        match self {
            Self::Ip(addr) => addr.fmt(f),
            Self::TorV3(key, port) => write!(f, "{}.onion:{port}", base32(&onion_bytes(key))),
            Self::I2p(hash) => write!(f, "{}.b32.i2p", base32(hash)),
            Self::Reticulum(hash) => write!(f, "rns:{}", HEXLOWER.encode(hash)),
        }
    }
}

impl FromStr for PeerAddress {
    type Err = InvalidPeerAddress;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        // The longest endpoint is a 56-character onion name and a u16 port.
        if input.len() > 56 + 7 + 5 || !input.is_ascii() {
            return Err(InvalidPeerAddress);
        }
        let name = input.to_ascii_lowercase();
        let address = if let Some((key, port)) = name.split_once(".onion:") {
            let bytes = BASE32_NOPAD_NOCASE
                .decode(key.as_bytes())
                .map_err(|_| InvalidPeerAddress)?;
            let key = bytes.first_chunk::<32>().ok_or(InvalidPeerAddress)?;
            if bytes != onion_bytes(key) || !port.bytes().all(|b| b.is_ascii_digit()) {
                return Err(InvalidPeerAddress);
            }
            Self::TorV3(*key, port.parse().map_err(|_| InvalidPeerAddress)?)
        } else if let Some(hash) = name.strip_suffix(".b32.i2p") {
            let bytes = BASE32_NOPAD_NOCASE
                .decode(hash.as_bytes())
                .map_err(|_| InvalidPeerAddress)?;
            Self::I2p(bytes.try_into().map_err(|_| InvalidPeerAddress)?)
        } else if let Some(hash) = name.strip_prefix("rns:") {
            let bytes = HEXLOWER
                .decode(hash.as_bytes())
                .map_err(|_| InvalidPeerAddress)?;
            Self::Reticulum(bytes.try_into().map_err(|_| InvalidPeerAddress)?)
        } else {
            Self::Ip(name.parse().map_err(|_| InvalidPeerAddress)?)
        };
        address
            .is_valid()
            .then_some(address)
            .ok_or(InvalidPeerAddress)
    }
}

pub(super) fn valid_length(op: u8, len: usize) -> bool {
    match op {
        GET => len == TAGGED_PREFIX,
        // Empty replies carry just a count. Every entry occupies 8, 20 or 36 bytes.
        REPLY => len == 8 || ((16..=MAX_ADDR_V2_PAYLOAD).contains(&len) && len.is_multiple_of(4)),
        _ => false,
    }
}

fn check(addresses: &[PeerAddress]) -> Result<(), ExtensionError> {
    if addresses.len() > MAX_ADDR_V2
        || addresses
            .iter()
            .enumerate()
            .any(|(i, addr)| !addr.is_valid() || addresses[..i].contains(addr))
    {
        return Err(InvalidAddresses);
    }
    Ok(())
}

pub(super) fn reply(tag: u32, addresses: &[PeerAddress]) -> Result<Vec<u8>, ExtensionError> {
    check(addresses)?;
    let mut out = tagged(ADDR_V2, REPLY, tag, 1 + addresses.len() * 36)?;
    out.push(addresses.len() as u8);
    for address in addresses {
        address.write_to(&mut out);
    }
    Ok(out)
}

// The outer codec already checked the operation, fixed offsets and payload cap.
pub(super) fn decode(payload: &[u8]) -> Result<ExtensionMessage, ExtensionError> {
    let tag = u32::from_be_bytes(payload[3..7].try_into().unwrap());
    if tag == 0 {
        return Err(InvalidTag);
    }
    if payload[2] == GET {
        return Ok(ExtensionMessage::GetAddrV2 { tag });
    }
    let count = usize::from(payload[TAGGED_PREFIX]);
    let mut body = &payload[TAGGED_PREFIX + 1..];
    if count > MAX_ADDR_V2 || body.len() < 8 * count {
        return Err(InvalidAddresses);
    }
    let mut addresses = Vec::with_capacity(count);
    for _ in 0..count {
        let (&[network, size], rest) = body.split_first_chunk::<2>().ok_or(InvalidAddresses)?;
        let (data, rest) = rest
            .split_at_checked(usize::from(size))
            .ok_or(InvalidAddresses)?;
        let (port, rest) = rest.split_first_chunk::<2>().ok_or(InvalidAddresses)?;
        addresses.push(PeerAddress::from_fields(
            network,
            data,
            u16::from_be_bytes(*port),
        )?);
        body = rest;
    }
    if !body.is_empty() {
        return Err(InvalidAddresses);
    }
    check(&addresses)?;
    Ok(ExtensionMessage::AddrV2 { tag, addresses })
}

#[cfg(test)]
mod tests;
