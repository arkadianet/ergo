//! The transaction in a request body, and the exact place of what is wrong
//! with it.

use std::collections::{BTreeMap, HashMap};
use std::fmt;

use ergo_primitives::digest::ModifierId;
use ergo_rest_json::decode::{
    decode_context_extension, decode_output, decode_output_with_mode, decode_scala_transaction,
    DecodeMode,
};
use ergo_rest_json::types::{
    nonnegative_long_from_json, ScalaAsset, ScalaDataInput, ScalaInput, ScalaOutputInput,
    ScalaSpendingProof, ScalaTransactionInput,
};
use ergo_ser::ergo_box::ErgoBox;
use serde::de::{Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};

/// JSON as it was written: members keep their order, which the bytes of a
/// context extension depend on, and numbers their full range.
#[derive(Debug, Clone, PartialEq)]
enum Json {
    Null,
    Bool,
    Integer(i128),
    /// A number of any other form, as it was written.
    Decimal(String),
    Text(String),
    List(Vec<Json>),
    Object(Vec<(String, Json)>),
}

impl<'de> Deserialize<'de> for Json {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct AnyJson;
        impl<'de> Visitor<'de> for AnyJson {
            type Value = Json;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("JSON")
            }
            fn visit_unit<E>(self) -> Result<Json, E> {
                Ok(Json::Null)
            }
            fn visit_bool<E>(self, _: bool) -> Result<Json, E> {
                Ok(Json::Bool)
            }
            fn visit_i64<E>(self, n: i64) -> Result<Json, E> {
                Ok(Json::Integer(n.into()))
            }
            fn visit_u64<E>(self, n: u64) -> Result<Json, E> {
                Ok(Json::Integer(n.into()))
            }
            fn visit_f64<E>(self, n: f64) -> Result<Json, E> {
                Ok(Json::Decimal(n.to_string()))
            }
            fn visit_str<E>(self, s: &str) -> Result<Json, E> {
                Ok(Json::Text(s.to_owned()))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Json, A::Error> {
                let mut items = Vec::new();
                while let Some(item) = seq.next_element()? {
                    items.push(item);
                }
                Ok(Json::List(items))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Json, A::Error> {
                let mut members = Vec::new();
                while let Some(member) = map.next_entry()? {
                    members.push(member);
                }
                // How serde_json hands over a number that is no 64-bit
                // integer (its feature `arbitrary_precision`).
                if let [(key, Json::Text(number))] = members.as_slice() {
                    if key == "$serde_json::private::Number" {
                        return Ok(match number.parse() {
                            Ok(n) => Json::Integer(n),
                            Err(_) => Json::Decimal(number.clone()),
                        });
                    }
                }
                Ok(Json::Object(members))
            }
        }
        deserializer.deserialize_any(AnyJson)
    }
}

impl Json {
    fn kind(&self) -> &'static str {
        match self {
            Json::Null => "null",
            Json::Bool => "a boolean",
            Json::Integer(_) => "a number",
            Json::Decimal(_) => "a number with a fraction or out of range",
            Json::Text(_) => "a string",
            Json::List(_) => "an array",
            Json::Object(_) => "an object",
        }
    }
}

/// The transaction of a request body.
#[derive(Debug)]
pub(super) struct ReadBody {
    pub bytes: Vec<u8>,
    /// Boxes the request brought along, by id.
    pub boxes: HashMap<[u8; 32], ErgoBox>,
    /// The id the body claims.
    pub claimed_id: Option<String>,
    pub notes: Vec<String>,
}

type Read<T> = Result<T, String>;

const MAX_NOTES: usize = 10;

struct Reader {
    notes: Vec<String>,
}

/// An object and its place in the body.
struct Object<'j> {
    place: String,
    members: &'j [(String, Json)],
}

impl<'j> Object<'j> {
    fn at(place: impl Into<String>, json: &'j Json) -> Read<Self> {
        let place = place.into();
        match json {
            Json::Object(members) => Ok(Self { place, members }),
            other => Err(format!("{place}: {}, expected an object", other.kind())),
        }
    }

    fn place_of(&self, name: &str) -> String {
        if self.place.is_empty() {
            name.to_owned()
        } else {
            format!("{}.{name}", self.place)
        }
    }

    /// A member; `null` counts as absent.
    fn get(&self, name: &str) -> Read<Option<&'j Json>> {
        let mut found = self.members.iter().filter(|(key, _)| key == name);
        let first = found.next().map(|(_, value)| value);
        if found.next().is_some() {
            return Err(format!("{}: given twice", self.place_of(name)));
        }
        Ok(first.filter(|value| **value != Json::Null))
    }

    fn need(&self, name: &str) -> Read<&'j Json> {
        self.get(name)?
            .ok_or_else(|| format!("{}: missing", self.place_of(name)))
    }

    fn list(&self, name: &str) -> Read<&'j [Json]> {
        match self.get(name)? {
            None => Ok(&[]),
            Some(Json::List(items)) => Ok(items),
            Some(other) => Err(format!(
                "{}: {}, expected an array",
                self.place_of(name),
                other.kind()
            )),
        }
    }
}

fn text<'j>(place: &str, json: &'j Json) -> Read<&'j str> {
    match json {
        Json::Text(text) => Ok(text),
        other => Err(format!("{place}: {}, expected a string", other.kind())),
    }
}

/// `text` as hex digits, of `length` characters if that is fixed.
fn hex<'j>(place: &str, json: &'j Json, length: Option<usize>) -> Read<&'j str> {
    let text = text(place, json)?;
    let count = text.chars().count();
    if let Some(length) = length.filter(|length| *length != count) {
        return Err(format!("{place}: {count} characters, expected {length}"));
    }
    if let Some((at, c)) = text
        .chars()
        .enumerate()
        .find(|(_, c)| !c.is_ascii_hexdigit())
    {
        return Err(format!("{place}: {c:?} at character {at} is no hex digit"));
    }
    if !count.is_multiple_of(2) {
        return Err(format!(
            "{place}: {count} hex digits, expected an even number"
        ));
    }
    Ok(text)
}

/// A whole number, written as a number or as a string.
fn number(place: &str, json: &Json, max: u64) -> Read<u64> {
    let n = match json {
        Json::Integer(n) => *n,
        Json::Text(text) => text
            .parse::<i128>()
            .map_err(|_| format!("{place}: {:?} is not a whole number", shown(text)))?,
        other => {
            return Err(format!(
                "{place}: {}, expected a whole number",
                other.kind()
            ))
        }
    };
    if n < 0 {
        return Err(format!("{place}: {n} is negative"));
    }
    u64::try_from(n)
        .ok()
        .filter(|n| *n <= max)
        .ok_or_else(|| format!("{place}: {n} is larger than {max}"))
}

/// An amount of nanoERG or of a token: also in the exact decimal forms that
/// submission takes, such as `1e9`.
fn amount(place: &str, json: &Json) -> Read<u64> {
    if let Json::Text(text) | Json::Decimal(text) = json {
        let decimal = serde_json::Value::String(text.clone());
        if let Ok(amount) = nonnegative_long_from_json("", &decimal) {
            return Ok(amount);
        }
    }
    number(place, json, i64::MAX as u64)
}

fn shown(text: &str) -> String {
    text.chars().take(40).collect()
}

const TRANSACTION: &[&str] = &["id", "size", "inputs", "dataInputs", "outputs"];
/// Members nodes, wallets and explorers add to a transaction or a box.
const ELSEWHERE: &[&str] = &[
    "blockId",
    "headerId",
    "inclusionHeight",
    "timestamp",
    "index",
    "globalIndex",
    "numConfirmations",
    "confirmationsCount",
    "coinbase",
    "fee",
    "confirmed",
    "transactionId",
    "boxId",
    "address",
    "outputBlockId",
    "outputTransactionId",
    "outputIndex",
    "outputGlobalIndex",
    "outputCreatedAt",
    "outputSettledAt",
    "settlementHeight",
    "spentTransactionId",
    "spendingHeight",
    "spendingProof",
    "mainChain",
    "ergoTreeConstants",
    "ergoTreeScript",
    "ergoTreeTemplateHash",
    "extension",
    "bytes",
    "epochs",
];
const BOX: &[&str] = &[
    "value",
    "ergoTree",
    "assets",
    "creationHeight",
    "additionalRegisters",
];

impl Reader {
    fn note(&mut self, note: String) {
        if self.notes.len() < MAX_NOTES {
            self.notes.push(note);
        }
    }

    /// Say which members are ignored though nobody is known to write them: a
    /// misspelt `assets` must not pass in silence.
    fn unknown(&mut self, object: &Object<'_>, known: &[&str]) {
        for (name, _) in object.members {
            if !known.contains(&name.as_str()) && !ELSEWHERE.contains(&name.as_str()) {
                let place = object.place_of(&shown(name));
                self.note(format!("{place} was ignored: no such field is known"));
            }
        }
    }

    fn extension(&self, object: &Object<'_>) -> Read<indexmap::IndexMap<String, String>> {
        let mut values = indexmap::IndexMap::new();
        let Some(json) = object.get("extension")? else {
            return Ok(values);
        };
        let extension = Object::at(object.place_of("extension"), json)?;
        for (key, value) in extension.members {
            let place = format!("{}[{:?}]", extension.place, shown(key));
            if key.parse::<u8>().is_err() {
                return Err(format!("{place}: the key is not a number from 0 to 127"));
            }
            let value = hex(&place, value, None)?.to_owned();
            if values.insert(key.clone(), value).is_some() {
                return Err(format!("{place}: given twice"));
            }
        }
        decode_context_extension(&values).map_err(|(_, detail)| placed(&object.place, &detail))?;
        Ok(values)
    }

    fn input(
        &mut self,
        index: usize,
        json: &Json,
        boxes: &mut HashMap<[u8; 32], ErgoBox>,
    ) -> Read<ScalaInput> {
        let object = Object::at(format!("inputs[{index}]"), json)?;
        self.unknown(&object, BOX);
        let box_id = self.box_id(&object, boxes)?;
        let spending_proof = match object.get("spendingProof")? {
            None => ScalaSpendingProof {
                proof_bytes: String::new(),
                extension: self.extension(&object)?,
            },
            Some(json) => {
                let proof = Object::at(object.place_of("spendingProof"), json)?;
                self.unknown(&proof, &["proofBytes", "extension"]);
                ScalaSpendingProof {
                    proof_bytes: match proof.get("proofBytes")? {
                        None => String::new(),
                        Some(json) => hex(&proof.place_of("proofBytes"), json, None)?.to_owned(),
                    },
                    extension: self.extension(&proof)?,
                }
            }
        };
        Ok(ScalaInput {
            box_id,
            spending_proof,
        })
    }

    /// The box id of an input, and the box itself where the body has its data.
    fn box_id(
        &mut self,
        object: &Object<'_>,
        boxes: &mut HashMap<[u8; 32], ErgoBox>,
    ) -> Read<String> {
        let box_id =
            hex(&object.place_of("boxId"), object.need("boxId")?, Some(64))?.to_ascii_lowercase();
        let whole = [
            "value",
            "ergoTree",
            "creationHeight",
            "transactionId",
            "index",
        ];
        for name in whole {
            if object.get(name)?.is_none() {
                return Ok(box_id);
            }
        }
        let output = self.output(object)?;
        // A box that exists may hold a script that a new output may not.
        let candidate = decode_output_with_mode(&output, DecodeMode::Preserve)
            .map_err(|(_, detail)| placed(&object.place, &detail))?;
        let transaction_id = hex(
            &object.place_of("transactionId"),
            object.need("transactionId")?,
            Some(64),
        )?;
        let mut id = [0; 32];
        hex::decode_to_slice(transaction_id, &mut id).map_err(|e| e.to_string())?;
        let held = ErgoBox {
            candidate,
            transaction_id: ModifierId::from_bytes(id),
            index: number(
                &object.place_of("index"),
                object.need("index")?,
                u16::MAX.into(),
            )? as u16,
        };
        match held.box_id() {
            Ok(id) if hex::encode(id.as_bytes()) == box_id => {
                boxes.insert(*id.as_bytes(), held);
            }
            Ok(id) => self.note(format!(
                "{}: the box data does not belong to this boxId (its id is {}) and was ignored",
                object.place,
                hex::encode(id.as_bytes())
            )),
            Err(error) => return Err(format!("{}: {error}", object.place)),
        }
        Ok(box_id)
    }

    fn output(&mut self, object: &Object<'_>) -> Read<ScalaOutputInput> {
        self.unknown(object, BOX);
        let value = amount(&object.place_of("value"), object.need("value")?)?;
        let ergo_tree = hex(&object.place_of("ergoTree"), object.need("ergoTree")?, None)?;
        let creation_height = number(
            &object.place_of("creationHeight"),
            object.need("creationHeight")?,
            i32::MAX as u64,
        )?;
        let mut assets = Vec::new();
        for (i, json) in object.list("assets")?.iter().enumerate() {
            let asset = Object::at(format!("{}[{i}]", object.place_of("assets")), json)?;
            let token_id = hex(&asset.place_of("tokenId"), asset.need("tokenId")?, Some(64))?;
            let amount = amount(&asset.place_of("amount"), asset.need("amount")?)?;
            assets.push(ScalaAsset {
                token_id: token_id.to_owned(),
                amount,
            });
        }
        let mut additional_registers = BTreeMap::new();
        if let Some(json) = object.get("additionalRegisters")? {
            let registers = Object::at(object.place_of("additionalRegisters"), json)?;
            for (name, value) in registers.members {
                let place = registers.place_of(&shown(name));
                if !["R4", "R5", "R6", "R7", "R8", "R9"].contains(&name.as_str()) {
                    return Err(format!("{place}: a box has only the registers R4 to R9"));
                }
                // Explorers write an object around the bytes.
                let value = match value {
                    Json::Object(_) => Object::at(place.clone(), value)?.need("serializedValue")?,
                    value => value,
                };
                let value = hex(&place, value, None)?.to_owned();
                if additional_registers.insert(name.clone(), value).is_some() {
                    return Err(format!("{place}: given twice"));
                }
            }
        }
        Ok(ScalaOutputInput {
            value,
            ergo_tree: ergo_tree.to_owned(),
            assets,
            creation_height: creation_height as u32,
            additional_registers,
        })
    }
}

/// The decoder's own words behind the place it was working at.
fn placed(place: &str, detail: &str) -> String {
    match detail.split_once(' ') {
        // It starts with the name of the member.
        Some((member, rest))
            if member.starts_with("ergoTree")
                || member.starts_with("extension")
                || member.starts_with("additionalRegisters") =>
        {
            format!("{place}.{}: {rest}", member.trim_end_matches(':'))
        }
        _ => format!("{place}: {detail}"),
    }
}

/// Read a request body. The error names the place and what is wrong there.
pub(super) fn read_body(body: &[u8]) -> Read<ReadBody> {
    let json: Json = serde_json::from_slice(body).map_err(|error| {
        if error.is_eof() && body.iter().all(u8::is_ascii_whitespace) {
            "the body is empty, expected a transaction as JSON".to_owned()
        } else {
            format!("the body is no JSON: {error}")
        }
    })?;
    let object = match &json {
        Json::Object(members) => Object {
            place: String::new(),
            members,
        },
        other => {
            return Err(format!(
                "the body is {}, expected a transaction as JSON object",
                other.kind()
            ))
        }
    };
    let mut reader = Reader { notes: Vec::new() };
    if object.get("inputs")?.is_none() {
        if let Some(bytes) = object.get("bytes")? {
            let bytes = hex("bytes", bytes, None)?;
            return Ok(ReadBody {
                bytes: hex::decode(bytes).map_err(|e| format!("bytes: {e}"))?,
                boxes: HashMap::new(),
                claimed_id: None,
                notes: reader.notes,
            });
        }
    }
    reader.unknown(&object, TRANSACTION);
    object.need("inputs")?;
    object.need("outputs")?;
    let mut boxes = HashMap::new();
    let mut transaction = ScalaTransactionInput {
        inputs: Vec::new(),
        data_inputs: Vec::new(),
        outputs: Vec::new(),
    };
    for (i, json) in object.list("inputs")?.iter().enumerate() {
        let input = reader.input(i, json, &mut boxes)?;
        transaction.inputs.push(input);
    }
    for (i, json) in object.list("dataInputs")?.iter().enumerate() {
        let data_input = Object::at(format!("dataInputs[{i}]"), json)?;
        reader.unknown(&data_input, BOX);
        let box_id = reader.box_id(&data_input, &mut boxes)?;
        transaction.data_inputs.push(ScalaDataInput { box_id });
    }
    for (i, json) in object.list("outputs")?.iter().enumerate() {
        let output = Object::at(format!("outputs[{i}]"), json)?;
        let read = reader.output(&output)?;
        decode_output(&read).map_err(|(_, detail)| placed(&output.place, &detail))?;
        transaction.outputs.push(read);
    }
    let claimed_id = match object.get("id")? {
        Some(Json::Text(id)) => Some(id.to_ascii_lowercase()),
        _ => None,
    };
    let bytes = decode_scala_transaction(&transaction).map_err(|(_, detail)| detail)?;
    Ok(ReadBody {
        bytes,
        boxes,
        claimed_id,
        notes: reader.notes,
    })
}
