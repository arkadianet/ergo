use ergo_primitives::reader::VlqReader;
use ergo_ser::sigma_type::SigmaType;
use ergo_ser::sigma_value::{read_value, SigmaValue};
use ergo_sigma::verify::{verify_sigma_proof, SigmaBoolean};
use std::collections::BTreeMap;

#[test]
fn response_and_challenge_bytes_match_reference() {
    let verdicts: BTreeMap<_, _> =
        include_str!("../../../test-vectors/reference-6.0.7/sigma-proofs/cases.jvm.tsv")
            .lines()
            .map(|line| {
                let fields: Vec<_> = line.split('\t').collect();
                (fields[0], fields[1].parse::<bool>().unwrap())
            })
            .collect();
    let mut count = 0;
    for line in include_str!("../../../test-vectors/reference-6.0.7/sigma-proofs/cases.tsv").lines()
    {
        let fields: Vec<_> = line.split('\t').collect();
        let proposition = hex::decode(fields[1]).unwrap();
        let SigmaValue::SigmaProp(proposition) =
            read_value(&mut VlqReader::new(&proposition), &SigmaType::SSigmaProp).unwrap()
        else {
            panic!("expected sigma proposition");
        };
        let result = verify_sigma_proof(
            &proposition,
            &hex::decode(fields[2]).unwrap(),
            &hex::decode(fields[3]).unwrap(),
        )
        .unwrap_or(false);
        assert_eq!(result, verdicts[fields[0]], "{}", fields[0]);
        count += 1;
    }
    assert_eq!(count, verdicts.len());
}

fn reference_leaf(name: &str) -> (SigmaBoolean, Vec<u8>, Vec<u8>) {
    let mut fields = include_str!("../../../test-vectors/reference-6.0.7/sigma-proofs/cases.tsv")
        .lines()
        .map(|line| line.split('\t'))
        .find(|fields| fields.clone().next() == Some(name))
        .unwrap()
        .skip(1)
        .map(|field| hex::decode(field).unwrap());
    let raw = fields.next().unwrap();
    let SigmaValue::SigmaProp(prop) =
        read_value(&mut VlqReader::new(&raw), &SigmaType::SSigmaProp).unwrap()
    else {
        panic!("expected sigma proposition")
    };
    (*prop, fields.next().unwrap(), fields.next().unwrap())
}

#[test]
fn short_response_is_padded_only_by_the_sigma_parser() {
    use ergo_sigma::schnorr::{verify_schnorr, SchnorrError};
    use ergo_sigma::verify::{extract_proof_leaves, SigmaVerifyError};

    let (prop, short, message) = reference_leaf("dlog_lz_z31_dropleading");
    let (_, full, _) = reference_leaf("dlog_lz_base");
    let SigmaBoolean::ProveDlog(pk) = &prop else {
        panic!("expected DLog")
    };
    assert!(matches!(
        verify_schnorr(pk.as_bytes(), &short, &message),
        Err(SchnorrError::ProofTooShort {
            expected: 56,
            actual: 55
        })
    ));
    assert!(verify_sigma_proof(&prop, &short, &message).unwrap());
    let leaves = extract_proof_leaves(&prop, &short).unwrap();
    assert_eq!(leaves[0].challenge, full[..24]);
    assert_eq!(leaves[0].response, full[24..]);
    assert_eq!(leaves[0].position, [0]);
    assert_eq!(
        leaves[0].commitment_bytes,
        extract_proof_leaves(&prop, &full).unwrap()[0].commitment_bytes
    );
    assert!(!verify_sigma_proof(&prop, &[], &message).unwrap());
    assert!(matches!(
        verify_sigma_proof(&prop, &short[..23], &message),
        Err(SigmaVerifyError::ProofTooShort { offset: 0 })
    ));
}

#[test]
fn trailing_bytes_are_a_local_policy_error_only_after_verification() {
    use ergo_sigma::policy::{LocalScriptPolicy, ScriptPolicyScope};
    use ergo_sigma::verify::SigmaVerifyError;

    for name in ["dlog_base", "dht_identity_base"] {
        let (prop, mut proof, message) = reference_leaf(name);
        proof.push(0);
        assert!(verify_sigma_proof(&prop, &proof, &message).unwrap());
        let _scope = ScriptPolicyScope::local(LocalScriptPolicy::STANDARD);
        assert!(matches!(
            verify_sigma_proof(&prop, &proof, &message),
            Err(SigmaVerifyError::ProofLengthPolicy { max: 56, len: 57 })
        ));
        proof[0] ^= 1;
        assert!(!verify_sigma_proof(&prop, &proof, &message).unwrap());
    }
}
