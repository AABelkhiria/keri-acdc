//! A credential read from bytes is the credential that was built, and anything else is refused.

use std::collections::BTreeMap;
use std::error::Error;

use keri_acdc::credential::{Credential, CredentialError, DIGEST_ALGORITHM};
use keri_protocol::said::{DEFAULT_SAID_LABEL, Said};
use keri_protocol::serialization::{Sad, SadValue, SerializedEvent};
use proptest::prelude::*;
use serde::Deserialize;

type Failure = Box<dyn Error>;

const FIXTURE: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/credential/v1.json"));

#[derive(Deserialize)]
struct Fixture {
    credentials: BTreeMap<String, Record>,
}

#[derive(Deserialize)]
struct Record {
    raw: String,
    said: String,
    attributes_said: String,
}

fn records() -> Result<BTreeMap<String, Record>, Failure> {
    Ok(serde_json::from_str::<Fixture>(FIXTURE)?.credentials)
}

/// The container with `change` applied and its `d` computed again, so only the change is wrong.
fn rebuilt(raw: &str, change: impl FnOnce(&mut Vec<(String, SadValue)>)) -> Result<Vec<u8>, Failure> {
    let parsed = SerializedEvent::parse(raw.as_bytes())?;
    let mut fields: Vec<(String, SadValue)> = parsed.sad().entries().map(|(l, v)| (l.to_owned(), v.clone())).collect();
    change(&mut fields);
    let mut sad = Sad::new();
    for (label, value) in fields {
        sad.insert(label, value)?;
    }
    let (_, sad) = Said::compute(&sad, DIGEST_ALGORITHM, DEFAULT_SAID_LABEL)?.into_parts();
    Ok(SerializedEvent::from_sad(sad)?.raw().to_vec())
}

fn field(parsed: Result<Credential, CredentialError>) -> Option<String> {
    match parsed {
        Err(CredentialError::Field { label }) => Some(label),
        _ => None,
    }
}

#[test]
fn every_recorded_credential_is_read_back() -> Result<(), Failure> {
    let records = records()?;
    assert!(!records.is_empty());
    for (name, record) in &records {
        let credential = Credential::parse(record.raw.as_bytes())?;
        assert_eq!(credential.raw(), record.raw.as_bytes(), "{name}");
        assert_eq!(credential.said().qb64()?, record.said, "{name}");
        assert_eq!(credential.attributes_said().qb64()?, record.attributes_said, "{name}");
        let sad = credential.sad();
        assert_eq!(sad.get_text("i"), Some(credential.issuer().qb64()?.as_str()), "{name}");
        assert_eq!(
            sad.get_text("ri"),
            Some(credential.registry().qb64()?.as_str()),
            "{name}"
        );
        assert_eq!(sad.get_text("s"), Some(credential.schema().qb64()?.as_str()), "{name}");
        let stamped = credential.attributes().and_then(|block| block.get_text("dt"));
        assert_eq!(stamped, Some(credential.timestamp().as_str()), "{name}");
        assert_eq!(credential.edges().is_some(), sad.contains("e"), "{name}");
        assert_eq!(credential.rules().is_some(), sad.contains("r"), "{name}");
    }
    Ok(())
}

#[test]
fn a_misshapen_credential_is_refused_by_the_field_at_fault() -> Result<(), Failure> {
    let records = records()?;
    let raw = &records.values().next().ok_or("no credential")?.raw;
    let remove = |label: &'static str| move |fields: &mut Vec<(String, SadValue)>| fields.retain(|(l, _)| l != label);
    for label in ["i", "ri", "s", "a"] {
        assert_eq!(
            field(Credential::parse(&rebuilt(raw, remove(label))?)),
            Some(label.to_owned())
        );
    }
    let swapped = rebuilt(raw, |fields| fields.swap(2, 3))?;
    assert!(field(Credential::parse(&swapped)).is_some());
    let unknown = rebuilt(raw, |fields| fields.push(("x".to_owned(), SadValue::text("y"))))?;
    assert_eq!(field(Credential::parse(&unknown)), Some("x".to_owned()));
    let compact = rebuilt(raw, |fields| {
        for (label, value) in fields.iter_mut() {
            if label == "a" {
                *value = SadValue::text("EK0GOjijKd8_RLYz9qDuuG29YbbXjU8yJuTQanf07b6P");
            }
        }
    })?;
    assert_eq!(field(Credential::parse(&compact)), Some("a".to_owned()));
    let undated = rebuilt(raw, |fields| {
        for (label, value) in fields.iter_mut() {
            if let (true, SadValue::Map(block)) = (label == "a", &mut *value) {
                let kept = block.entries().filter(|(l, _)| *l != "dt");
                let mut without = Sad::new();
                for (l, v) in kept.map(|(l, v)| (l.to_owned(), v.clone())).collect::<Vec<_>>() {
                    let _ = without.insert(l, v);
                }
                let computed = Said::compute(&without, DIGEST_ALGORITHM, DEFAULT_SAID_LABEL);
                if let Ok(computed) = computed {
                    *value = SadValue::Map(computed.into_parts().1);
                }
            }
        }
    })?;
    assert_eq!(field(Credential::parse(&undated)), Some("dt".to_owned()));
    Ok(())
}

#[test]
fn a_credential_whose_attributes_do_not_match_their_digest_is_refused() -> Result<(), Failure> {
    let records = records()?;
    let raw = &records.values().next().ok_or("no credential")?.raw;
    // The container's own digest is right; the attribute block's is not.
    let altered = rebuilt(raw, |fields| {
        for (label, value) in fields.iter_mut() {
            if let (true, SadValue::Map(block)) = (label == "a", &mut *value) {
                let _ = block.insert("added", SadValue::text("later"));
            }
        }
    })?;
    assert!(matches!(Credential::parse(&altered), Err(CredentialError::Said { .. })));
    Ok(())
}

#[test]
fn bytes_that_are_not_one_credential_are_refused() -> Result<(), Failure> {
    let records = records()?;
    let raw = records.values().next().ok_or("no credential")?.raw.as_bytes();
    let mut trailing = raw.to_vec();
    trailing.extend_from_slice(b"-VAA");
    assert!(matches!(
        Credential::parse(&trailing),
        Err(CredentialError::Serialization { .. })
    ));
    assert!(matches!(
        Credential::parse(raw.get(..raw.len() / 2).unwrap_or_default()),
        Err(CredentialError::Serialization { .. })
    ));
    assert!(Credential::parse(b"").is_err());
    let event = br#"{"v":"KERI10JSON00002e_","t":"rpy","d":"EAAA"}"#;
    assert!(Credential::parse(event).is_err());
    Ok(())
}

proptest! {
    #[test]
    fn a_credential_with_a_byte_changed_is_refused(position in 0_usize..4096, byte in any::<u8>()) {
        let records = records().map_err(|error| TestCaseError::fail(error.to_string()))?;
        for record in records.values() {
            let mut bytes = record.raw.clone().into_bytes();
            let at = position % bytes.len();
            if bytes.get(at) == Some(&byte) {
                continue;
            }
            if let Some(slot) = bytes.get_mut(at) {
                *slot = byte;
            }
            prop_assert!(Credential::parse(&bytes).is_err());
        }
    }
}
