//! Sigma propositions, hints and external secrets in the JSON of the Scala
//! node's `ApiCodecs`, to and from the engine's own form.

use ergo_wallet_protocol::scala::sending::{
    node_position_from_str, ExternalSecretDto, FirstProverMessageJson, HintDto, SigmaBooleanJson,
    TxHintsBagDto,
};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};

/// `ProveDlogCode` and `ProveDiffieHellmanTupleCode` as signed bytes.
const DLOG: i64 = -51;
const DHT: i64 = -50;
/// Bytes of a challenge, a response scalar and a point.
const CHALLENGE: usize = 24;
const SCALAR: usize = 32;
const POINT: usize = 33;

type Result<T> = std::result::Result<T, String>;

/// `secrets` of a signing or commitment request.
#[derive(Default, Deserialize)]
pub(crate) struct Secrets {
    #[serde(default, deserialize_with = "super::extract::nullable")]
    dlog: Vec<String>,
    #[serde(default, deserialize_with = "super::extract::nullable")]
    dht: Vec<DhtSecret>,
}

#[derive(Deserialize)]
struct DhtSecret {
    secret: String,
    g: String,
    h: String,
    u: String,
    v: String,
}

impl Secrets {
    pub(crate) fn into_engine(self) -> Option<Vec<ExternalSecretDto>> {
        let dlog = self
            .dlog
            .into_iter()
            .map(|dlog| ExternalSecretDto::Dlog { dlog });
        let dht = self
            .dht
            .into_iter()
            .map(|secret| ExternalSecretDto::DhTuple {
                g: secret.g,
                h: secret.h,
                u: secret.u,
                v: secret.v,
                x: secret.secret,
            });
        let secrets: Vec<_> = dlog.chain(dht).collect();
        (!secrets.is_empty()).then_some(secrets)
    }
}

/// A proposition of `extractHints` in the engine's form: a public key as hex,
/// or the four points of a Diffie-Hellman tuple as JSON text.
pub(crate) fn proposition(value: &Value) -> Result<String> {
    let leaf = leaf_from_scala(value)?.inner;
    match leaf["type"].as_str() {
        Some("proveDlog") => Ok(leaf["h"].as_str().unwrap_or_default().to_owned()),
        _ => {
            Ok(json!({"g": leaf["g"], "h": leaf["h"], "u": leaf["u"], "v": leaf["v"]}).to_string())
        }
    }
}

pub(crate) fn bag_to_scala(bag: &TxHintsBagDto) -> Value {
    // An input with hints is in both parts, if only with an empty list.
    let inputs: BTreeSet<&String> = bag
        .secret_hints
        .keys()
        .chain(bag.public_hints.keys())
        .collect();
    let part = |hints: &BTreeMap<String, Vec<HintDto>>| -> Value {
        inputs
            .iter()
            .map(|input| {
                let hints = hints.get(*input).into_iter().flatten();
                let hints = hints.map(hint_to_scala).collect();
                ((*input).clone(), Value::Array(hints))
            })
            .collect::<Map<_, _>>()
            .into()
    };
    json!({
        "secretHints": part(&bag.secret_hints),
        "publicHints": part(&bag.public_hints),
    })
}

fn hint_to_scala(hint: &HintDto) -> Value {
    let commitment = |name: &str, image, message: &FirstProverMessageJson, position| {
        let mut json = json!({
            "hint": name,
            "pubkey": leaf_to_scala(image),
            "position": position,
        });
        match message {
            FirstProverMessageJson::Dlog { a } => {
                json["type"] = "dlog".into();
                json["a"] = a.as_str().into();
            }
            FirstProverMessageJson::DhTuple { a, b } => {
                json["type"] = "dht".into();
                json["a"] = a.as_str().into();
                json["b"] = b.as_str().into();
            }
        }
        json
    };
    let proof = |name: &str, image, challenge: &String, response: &String, position| {
        json!({
            "hint": name,
            "challenge": challenge,
            "pubkey": leaf_to_scala(image),
            // `SigSerializer.toProofBytes` of one leaf.
            "proof": format!("{challenge}{response}"),
            "position": position,
        })
    };
    match hint {
        HintDto::RealCommitment {
            image,
            commitment: message,
            position,
        } => commitment("cmtReal", image, message, position),
        HintDto::SimulatedCommitment {
            image,
            commitment: message,
            position,
            ..
        } => commitment("cmtSimulated", image, message, position),
        HintDto::OwnCommitment {
            image,
            secret,
            commitment: message,
            position,
        } => {
            let mut json = commitment("cmtWithSecret", image, message, position);
            json["secret"] = secret.as_str().into();
            json
        }
        HintDto::RealSecretProof {
            image,
            challenge,
            response,
            position,
        } => proof("proofReal", image, challenge, response, position),
        HintDto::SimulatedSecretProof {
            image,
            challenge,
            response,
            position,
        } => proof("proofSimulated", image, challenge, response, position),
    }
}

/// The engine names a leaf by `type`, Scala by its operation code.
fn leaf_to_scala(leaf: &SigmaBooleanJson) -> Value {
    let mut json = leaf.inner.clone();
    if let Some(members) = json.as_object_mut() {
        let code = match members.remove("type").as_ref().and_then(Value::as_str) {
            Some("proveDhTuple") => DHT,
            _ => DLOG,
        };
        members.insert("op".into(), code.into());
    }
    json
}

fn leaf_from_scala(value: &Value) -> Result<SigmaBooleanJson> {
    let (name, points): (_, &[&str]) = match value["op"].as_i64() {
        Some(DLOG) => ("proveDlog", &["h"]),
        Some(DHT) => ("proveDhTuple", &["g", "h", "u", "v"]),
        _ => return Err("a proposition must have op -51 (dlog) or -50 (dht)".into()),
    };
    let mut leaf = Map::from_iter([("type".to_owned(), Value::from(name))]);
    for point in points {
        leaf.insert((*point).to_owned(), hex_member(value, point, POINT)?.into());
    }
    Ok(SigmaBooleanJson { inner: leaf.into() })
}

/// `hints` of a signing request.
#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ScalaBag {
    #[serde(default, deserialize_with = "super::extract::nullable")]
    secret_hints: BTreeMap<String, Vec<Value>>,
    #[serde(default, deserialize_with = "super::extract::nullable")]
    public_hints: BTreeMap<String, Vec<Value>>,
}

impl ScalaBag {
    pub(crate) fn into_engine(self) -> Result<TxHintsBagDto> {
        let hints = |hints: BTreeMap<String, Vec<Value>>| {
            hints
                .into_iter()
                .map(|(input, hints)| {
                    input
                        .parse::<u32>()
                        .map_err(|_| format!("hints: {input} is not an input index"))?;
                    let hints = hints.iter().map(hint_from_scala).collect::<Result<_>>();
                    Ok((input, hints?))
                })
                .collect::<Result<_>>()
        };
        Ok(TxHintsBagDto {
            secret_hints: hints(self.secret_hints)?,
            public_hints: hints(self.public_hints)?,
        })
    }
}

fn hint_from_scala(hint: &Value) -> Result<HintDto> {
    let image = leaf_from_scala(&hint["pubkey"])?;
    let position = member(hint, "position")?.to_owned();
    node_position_from_str(&position)?;
    let commitment = || match hint["type"].as_str() {
        Some("dlog") => Ok(FirstProverMessageJson::Dlog {
            a: hex_member(hint, "a", POINT)?,
        }),
        Some("dht") => Ok(FirstProverMessageJson::DhTuple {
            a: hex_member(hint, "a", POINT)?,
            b: hex_member(hint, "b", POINT)?,
        }),
        _ => Err("a commitment must have type dlog or dht".to_owned()),
    };
    // The proof starts with the challenge, which the hint also names.
    let proof = || {
        let challenge = hex_member(hint, "challenge", CHALLENGE)?;
        let proof = hex_member(hint, "proof", CHALLENGE + SCALAR)?;
        match proof.strip_prefix(challenge.as_str()) {
            Some(response) => Ok((challenge.clone(), response.to_owned())),
            None => Err("the proof does not start with its challenge".to_owned()),
        }
    };
    Ok(match hint["hint"].as_str() {
        Some("cmtReal") => HintDto::RealCommitment {
            image,
            commitment: commitment()?,
            position,
        },
        Some("cmtSimulated") => HintDto::SimulatedCommitment {
            image,
            commitment: commitment()?,
            // Not part of Scala's JSON, and signing does not read it.
            challenge: "00".repeat(CHALLENGE),
            position,
        },
        Some("cmtWithSecret") => HintDto::OwnCommitment {
            image,
            commitment: commitment()?,
            secret: secret(hint)?,
            position,
        },
        Some("proofReal") => {
            let (challenge, response) = proof()?;
            HintDto::RealSecretProof {
                image,
                challenge,
                response,
                position,
            }
        }
        Some("proofSimulated") => {
            let (challenge, response) = proof()?;
            HintDto::SimulatedSecretProof {
                image,
                challenge,
                response,
                position,
            }
        }
        _ => return Err("unknown hint".into()),
    })
}

/// The nonce of an own commitment, or the daemon's handle for one. Its value
/// must not show in an error.
fn secret(hint: &Value) -> Result<String> {
    let secret = member(hint, "secret")?;
    if secret.starts_with(ergo_wallet_service::engine::NONCE_HANDLE_PREFIX) {
        return Ok(secret.to_owned());
    }
    hex_member(hint, "secret", SCALAR)
}

fn member<'a>(value: &'a Value, name: &str) -> Result<&'a str> {
    value[name]
        .as_str()
        .ok_or_else(|| format!("{name} must be a string"))
}

fn hex_member(value: &Value, name: &str, bytes: usize) -> Result<String> {
    let text = member(value, name)?;
    match hex::decode(text) {
        Ok(decoded) if decoded.len() == bytes => Ok(hex::encode(decoded)),
        _ => Err(format!("{name} must be {bytes} bytes as hex")),
    }
}
