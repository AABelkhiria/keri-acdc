//! Replays what the pinned keripy made of schemas, of JSON checked against them and of the
//! credentials offered to its verifier.
#![cfg(feature = "json-schema")]

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::error::Error;

use keri_acdc::credential::{Credential, RegistryIdentifier};
use keri_acdc::schema::{Schema, SchemaError};
use keri_acdc::verify::{self, CredentialSource, SchemaSource, Status, StatusSource, VerifyError};
use keri_protocol::said::Said;
use serde::Deserialize;

type Failure = Box<dyn Error>;

const ACCEPTED: &str = "Accepted";

/// Steps keripy and this crate answer differently: the step, keripy's answer, this crate's.
const DIFFERENT: &[(&str, &str, &str)] = &[
    ("chained_by_another", "MissingChainError", "Unbound"),
    ("chained_to_nobodys_i2i", "MissingChainError", "Unbound"),
    ("chained_di2i", "NotImplementedError", "Unsupported"),
    ("chained_to_another_schema", ACCEPTED, "ChainSchema"),
    ("edge_that_is_text", "TypeError", "Edge"),
    ("edge_without_a_node", "KeyError", "Edge"),
    ("attributes_changed", ACCEPTED, "Unreadable"),
];

#[derive(Deserialize)]
struct Fixture {
    schemas: Vec<Read>,
    validations: Vec<Validation>,
    verifier: Verifier,
}

#[derive(Deserialize)]
struct Read {
    name: String,
    raw: String,
    keripy: String,
    said: Option<String>,
}

#[derive(Deserialize)]
struct Validation {
    name: String,
    schema: String,
    json: String,
    keripy: String,
}

#[derive(Deserialize)]
struct Verifier {
    steps: Vec<Step>,
}

#[derive(Deserialize)]
struct Step {
    name: String,
    credential: String,
    said: String,
    statuses: BTreeMap<String, String>,
    held: Vec<String>,
    schemas: Vec<String>,
    keripy: String,
}

fn fixture() -> Result<Fixture, Failure> {
    Ok(serde_json::from_str(include_str!(
        "../fixtures/verifier-keripy/v1.json"
    ))?)
}

/// What keripy knew when it was offered a credential.
#[derive(Default)]
struct Known {
    statuses: BTreeMap<String, Status>,
    credentials: BTreeMap<String, Credential>,
    schemas: BTreeMap<String, Schema>,
}

impl StatusSource for Known {
    type Error = Infallible;

    fn status(&self, _: &RegistryIdentifier, credential: &Said) -> Result<Option<Status>, Infallible> {
        Ok(credential
            .qb64()
            .ok()
            .and_then(|said| self.statuses.get(&said).copied()))
    }
}

impl CredentialSource for Known {
    type Error = Infallible;

    fn credential(&self, said: &Said) -> Result<Option<Credential>, Infallible> {
        Ok(said.qb64().ok().and_then(|said| self.credentials.get(&said).cloned()))
    }
}

impl SchemaSource for Known {
    type Error = Infallible;

    fn schema(&self, said: &Said) -> Result<Option<Schema>, Infallible> {
        Ok(said.qb64().ok().and_then(|said| self.schemas.get(&said).cloned()))
    }
}

/// Status, schema, chain, in keripy's order. keripy keeps a revoked credential.
fn verified(credential: &Credential, known: &Known) -> &'static str {
    let checks = [
        match verify::status(credential, known) {
            Err(VerifyError::Revoked) => Ok(()),
            other => other,
        },
        verify::schema(credential, known),
        verify::chain(credential, known, known),
    ];
    match checks.into_iter().find_map(Result::err) {
        None => ACCEPTED,
        Some(VerifyError::Unknown) => "MissingRegistryError",
        Some(VerifyError::MissingSchema) => "MissingSchemaError",
        Some(VerifyError::Schema(_)) => "FailedSchemaValidationError",
        Some(VerifyError::MissingChain { .. }) => "MissingChainError",
        Some(VerifyError::RevokedChain { .. }) => "RevokedChainError",
        Some(VerifyError::Unbound { .. }) => "Unbound",
        Some(VerifyError::ChainSchema { .. }) => "ChainSchema",
        Some(VerifyError::Unsupported { .. }) => "Unsupported",
        Some(VerifyError::Edge { .. }) => "Edge",
        Some(_) => "Other",
    }
}

#[test]
fn schemas_are_read_as_keripy_reads_them() -> Result<(), Failure> {
    for read in fixture()?.schemas {
        let parsed = Schema::parse(read.raw.as_bytes());
        // keripy refuses an invalid JSON Schema when read; here it is refused when used.
        let usable = parsed.and_then(|schema| match schema.validate(b"{}") {
            Err(error @ SchemaError::Unusable { .. }) => Err(error),
            _ => Ok(schema),
        });
        assert_eq!(usable.is_ok(), read.keripy == ACCEPTED, "{}", read.name);
        if let Ok(schema) = usable {
            assert_eq!(Some(schema.said().qb64()?), read.said, "{}", read.name);
        }
    }
    Ok(())
}

#[test]
fn json_conforms_where_keripy_says_it_does() -> Result<(), Failure> {
    let fixture = fixture()?;
    let mut schemas = BTreeMap::new();
    for read in fixture.schemas.iter().filter(|read| read.keripy == ACCEPTED) {
        let schema = Schema::parse(read.raw.as_bytes())?;
        schemas.insert(schema.said().qb64()?, schema);
    }
    for validation in fixture.validations {
        let schema = schemas.get(&validation.schema).ok_or("schema")?;
        let conforms = schema.validate(validation.json.as_bytes());
        assert_eq!(conforms.is_ok(), validation.keripy == ACCEPTED, "{}", validation.name);
    }
    Ok(())
}

#[test]
fn credentials_verify_as_keripys_verifier_says() -> Result<(), Failure> {
    let fixture = fixture()?;
    let mut schemas = BTreeMap::new();
    for read in fixture.schemas.iter().filter(|read| read.keripy == ACCEPTED) {
        let schema = Schema::parse(read.raw.as_bytes())?;
        schemas.insert(schema.said().qb64()?, schema);
    }
    let offered: BTreeMap<&str, &str> = fixture
        .verifier
        .steps
        .iter()
        .map(|step| (&*step.said, &*step.credential))
        .collect();
    let mut different = Vec::new();
    for step in &fixture.verifier.steps {
        let mut known = Known::default();
        for (said, status) in &step.statuses {
            let status = if status == "Revoked" {
                Status::Revoked
            } else {
                Status::Issued
            };
            known.statuses.insert(said.clone(), status);
        }
        for said in &step.held {
            let raw = offered.get(said.as_str()).ok_or("held credential")?;
            if let Ok(credential) = Credential::parse(raw.as_bytes()) {
                known.credentials.insert(said.clone(), credential);
            }
        }
        for said in &step.schemas {
            known
                .schemas
                .insert(said.clone(), schemas.get(said).ok_or("held schema")?.clone());
        }
        let ours = match Credential::parse(step.credential.as_bytes()) {
            Ok(credential) => verified(&credential, &known),
            Err(_) => "Unreadable",
        };
        if ours != step.keripy {
            different.push((step.name.as_str(), step.keripy.as_str(), ours));
        }
    }
    different.sort_unstable();
    let mut expected = DIFFERENT.to_vec();
    expected.sort_unstable();
    assert_eq!(different, expected);
    Ok(())
}
