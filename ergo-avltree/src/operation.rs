use anyhow::{anyhow, Result};
use byteorder::{BigEndian, ByteOrder};
use bytes::Bytes;

pub const DIGEST_LENGTH: usize = 32;

pub type ADKey = Bytes;
pub type ADValue = Bytes;
pub type ADDigest = Bytes;
pub type Digest32 = [u8; DIGEST_LENGTH];

#[derive(Debug, Clone)]
pub enum Operation {
    Lookup(ADKey),
    UnknownModification(ADKey),
    Insert(KeyValue),
    Update(KeyValue),
    InsertOrUpdate(KeyValue),
    UpdateLongBy(KeyDelta),
    Remove(ADKey),
    RemoveIfExists(ADKey),
}

#[derive(Debug, Clone)]
pub struct KeyDelta {
    pub key: ADKey,
    pub delta: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyValue {
    pub key: ADKey,
    pub value: ADValue,
}

impl Operation {
    pub fn key(&self) -> ADKey {
        self.key_ref().clone()
    }

    /// Borrow the addressed key without cloning its backing buffer.
    pub fn key_ref(&self) -> &ADKey {
        match self {
            Operation::Lookup(key) => key,
            Operation::UnknownModification(key) => key,
            Operation::Insert(kv) => &kv.key,
            Operation::InsertOrUpdate(kv) => &kv.key,
            Operation::Update(kv) => &kv.key,
            Operation::UpdateLongBy(delta) => &delta.key,
            Operation::Remove(key) => key,
            Operation::RemoveIfExists(key) => key,
        }
    }

    pub fn value(&self) -> Option<ADValue> {
        match self {
            Operation::Lookup(_key) => None,
            Operation::UnknownModification(_key) => None,
            Operation::Insert(kv) => Some(kv.value.clone()),
            Operation::InsertOrUpdate(kv) => Some(kv.value.clone()),
            Operation::Update(kv) => Some(kv.value.clone()),
            Operation::UpdateLongBy(_delta) => None,
            Operation::Remove(_key) => None,
            Operation::RemoveIfExists(_key) => None,
        }
    }

    pub fn update_fn(&self, old_value: Option<ADValue>) -> Result<Option<ADValue>> {
        match self {
            Operation::Lookup(_) => Ok(None),
            Operation::UnknownModification(_) => Ok(old_value),
            Operation::Insert(kv) => match old_value {
                None => Ok(Some(kv.value.clone())),
                Some(_) => Err(anyhow!("Key {:?} already exists", kv.key)),
            },
            Operation::Update(kv) => match old_value {
                None => Err(anyhow!("Key {:?} does not exists", kv.key)),
                Some(_) => Ok(Some(kv.value.clone())),
            },
            Operation::InsertOrUpdate(kv) => Ok(Some(kv.value.clone())),
            Operation::Remove(key) => match old_value {
                None => Err(anyhow!("Key {:?} does not exists", key)),
                Some(_) => Ok(None),
            },
            Operation::RemoveIfExists(_key) => Ok(None),
            /*
             * If the key exists in the tree, add delta to its value, fail if
             * the result is negative, and remove the key if the result is equal to 0.
             * If the key does not exist in the tree, treat it as if its value is 0:
             * insert the key with value delta if delta is positive,
             * fail if delta is negative, and do nothing if delta is 0.
             */
            Operation::UpdateLongBy(kv) => match old_value {
                m if kv.delta == 0 => Ok(m),
                None if kv.delta > 0 => Ok(Some(Bytes::copy_from_slice(&kv.delta.to_be_bytes()))),
                None if kv.delta < 0 => Err(anyhow!("Trying to decrease non-existing value")),
                Some(old) => {
                    // Checked, not wrapping: the old value comes from the proof
                    // and the delta from the operation, so the sum can leave
                    // i64 in either direction. A plain `+` panics in debug and
                    // wraps in release, and the sign tests below would then run
                    // on the wrapped value -- turning a negative overflow into
                    // a large positive stored value, or into a removal when the
                    // wrap lands exactly on zero. The reference adds with
                    // Math.addExact, whose ArithmeticException is NonFatal and
                    // so becomes a failed operation.
                    // The reference reads the old value with Longs.fromByteArray,
                    // which requires at least 8 bytes and reads the first 8; a
                    // shorter value fails the operation instead of panicking.
                    if old.len() < 8 {
                        return Err(anyhow!("Old value is shorter than 8 bytes"));
                    }
                    match BigEndian::read_i64(&old[..8]).checked_add(kv.delta) {
                        None => Err(anyhow!("New value overflows i64")),
                        Some(0) => Ok(None),
                        Some(new_val) if new_val > 0 => {
                            Ok(Some(Bytes::copy_from_slice(&new_val.to_be_bytes())))
                        }
                        Some(_) => Err(anyhow!("New value is negative")),
                    }
                }
                None => Ok(None), // should not happen, but rust compiler ca not infer it
            },
        }
    }
}
