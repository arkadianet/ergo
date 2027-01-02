//! Tag and value codecs shared by projection and queries. Keys sort in
//! byte order. A present empty value is different from a removal.
use super::{invalid, Id};
use ergo_storage::wire::{put_blob, put_var, var_len, Cursor};
use std::io::Result;

pub const BOX_ID: u8 = 0x01;
pub const TX_ID: u8 = 0x02;
pub const SPENT: u8 = 0x03;
pub const ADDRESS: u8 = 0x10;
pub const ACTIVITY: u8 = 0x11;
pub const TEMPLATE: u8 = 0x12;
pub const TOKEN: u8 = 0x13;
pub const BOX: u8 = 0x20;
pub const LIVE_ADDRESS: u8 = 0x21;
pub const LIVE_TEMPLATE: u8 = 0x22;
pub const LIVE_TOKEN: u8 = 0x23;
pub const RENT: u8 = 0x24;
pub const ERG: u8 = 0x25;
pub const BALANCE: u8 = 0x26;
pub const METADATA: u8 = 0x27;

pub fn key(tag: u8, id: &[u8]) -> Vec<u8> {
    key_with_suffix(tag, id, 0)
}

fn key_with_suffix(tag: u8, id: &[u8], suffix: usize) -> Vec<u8> {
    let mut key = Vec::with_capacity(1 + id.len() + suffix);
    key.push(tag);
    key.extend_from_slice(id);
    key
}

pub fn list(tag: u8, id: &[u8], n: u64) -> Vec<u8> {
    // Token history has an extra ordinal after the box number.
    let mut out = key_with_suffix(tag, id, 8 + usize::from(tag == TOKEN));
    out.extend_from_slice(&n.to_be_bytes());
    out
}

pub fn by_id(tag: u8, id: &Id, number: u64) -> Vec<u8> {
    let mut out = key_with_suffix(tag, &id[..8], var_len(number));
    put_var(&mut out, number);
    out
}

pub fn balance(address: &Id, token: &Id) -> Vec<u8> {
    let mut out = key_with_suffix(BALANCE, address, token.len());
    out.extend_from_slice(token);
    out
}

pub fn rent(height: u32, number: u64) -> Vec<u8> {
    list(RENT, &height.to_be_bytes(), number)
}

pub fn amount(n: u64) -> Vec<u8> {
    let mut value = Vec::new();
    put_var(&mut value, n);
    value
}

pub fn read_amount(bytes: &[u8]) -> Result<u64> {
    let mut c = Cursor::new(bytes);
    let n = c.var()?;
    c.end()?;
    Ok(n)
}

fn small(c: &mut Cursor<'_>) -> Result<u32> {
    c.var()?
        .try_into()
        .map_err(|_| invalid("indexed value exceeds u32"))
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct LiveBox {
    pub number: u64,
    pub value: u64,
    pub inclusion: u32,
    pub creation: u32,
    pub length: u32,
    pub address: Id,
    pub template: Option<Id>,
    pub tokens: Vec<(Id, u64)>,
}

impl LiveBox {
    pub fn encode(&self) -> Vec<u8> {
        let size = var_len(self.number)
            + var_len(self.value)
            + var_len(self.inclusion.into())
            + var_len(self.creation.into())
            + var_len(self.length.into())
            + self.address.len()
            + 1
            + self.template.as_ref().map_or(0, |id| id.len())
            + var_len(self.tokens.len() as u64)
            + self
                .tokens
                .iter()
                .map(|(k, n)| k.len() + var_len(*n))
                .sum::<usize>();
        let mut bytes = Vec::with_capacity(size);
        put_var(&mut bytes, self.number);
        put_var(&mut bytes, self.value);
        put_var(&mut bytes, self.inclusion.into());
        put_var(&mut bytes, self.creation.into());
        put_var(&mut bytes, self.length.into());
        bytes.extend_from_slice(&self.address);
        bytes.push(u8::from(self.template.is_some()));
        if let Some(t) = self.template {
            bytes.extend_from_slice(&t);
        }
        put_var(&mut bytes, self.tokens.len() as u64);
        for (k, n) in &self.tokens {
            bytes.extend_from_slice(k);
            put_var(&mut bytes, *n);
        }
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut c = Cursor::new(bytes);
        let number = c.var()?;
        let value = c.var()?;
        let inclusion = small(&mut c)?;
        let creation = small(&mut c)?;
        let length = small(&mut c)?;
        let address = c.array()?;
        let template = match c.u8()? {
            0 => None,
            1 => Some(c.array()?),
            _ => return Err(invalid("invalid template flag")),
        };
        let count = small(&mut c)? as usize;
        if count > c.left() / 33 || length == 0 || inclusion == 0 {
            return Err(invalid("invalid indexed box dimensions"));
        }
        let mut tokens = Vec::with_capacity(count);
        for _ in 0..count {
            tokens.push((c.array()?, c.var()?));
        }
        c.end()?;
        Ok(Self {
            number,
            value,
            inclusion,
            creation,
            length,
            address,
            template,
            tokens,
        })
    }

    pub fn rent_value(&self, id: &Id) -> Vec<u8> {
        let mut bytes =
            Vec::with_capacity(id.len() + var_len(self.value) + var_len(self.length.into()));
        bytes.extend_from_slice(id);
        put_var(&mut bytes, self.value);
        put_var(&mut bytes, self.length.into());
        bytes
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Balance {
    pub amount: u64,
    pub first_box: u64,
    pub ordinal: u32,
}

impl Balance {
    pub fn encode(self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(var_len(self.amount) + 12);
        put_var(&mut bytes, self.amount);
        bytes.extend_from_slice(&self.first_box.to_be_bytes());
        bytes.extend_from_slice(&self.ordinal.to_be_bytes());
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut c = Cursor::new(bytes);
        let amount = c.var()?;
        let first_box = u64::from_be_bytes(c.array()?);
        let ordinal = u32::from_be_bytes(c.array()?);
        c.end()?;
        if amount == 0 {
            return Err(invalid("zero token balance has a live row"));
        }
        Ok(Self {
            amount,
            first_box,
            ordinal,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Metadata {
    pub creating_box: Id,
    pub emission: u64,
    pub name: String,
    pub description: String,
    pub decimals: i32,
}

impl Metadata {
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = self.creating_box.to_vec();
        put_var(&mut bytes, self.emission);
        put_blob(&mut bytes, self.name.as_bytes());
        put_blob(&mut bytes, self.description.as_bytes());
        bytes.extend_from_slice(&self.decimals.to_le_bytes());
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        fn text(c: &mut Cursor<'_>) -> Result<String> {
            std::str::from_utf8(c.blob(c.left())?)
                .map(str::to_owned)
                .map_err(|_| invalid("invalid token metadata UTF-8"))
        }
        let mut c = Cursor::new(bytes);
        let creating_box = c.array()?;
        let emission = c.var()?;
        let name = text(&mut c)?;
        let description = text(&mut c)?;
        let decimals = i32::from_le_bytes(c.array()?);
        c.end()?;
        Ok(Self {
            creating_box,
            emission,
            name,
            description,
            decimals,
        })
    }
}
