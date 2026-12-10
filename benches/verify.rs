//! Microbenchmark for reading a received credential and checking its schema and its chain.

use std::convert::Infallible;
use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use keri_acdc::credential::{Credential, RegistryIdentifier};
use keri_acdc::schema::Schema;
use keri_acdc::verify::{self, CredentialSource, SchemaSource, Status, StatusSource};
use keri_protocol::said::Said;
use serde::Deserialize;

#[derive(Deserialize)]
struct Fixture {
    schemas: Vec<Read>,
    verifier: Verifier,
}

#[derive(Deserialize)]
struct Read {
    name: String,
    raw: String,
}

#[derive(Deserialize)]
struct Verifier {
    steps: Vec<Step>,
}

#[derive(Deserialize)]
struct Step {
    name: String,
    credential: String,
}

/// One schema and one credential, held and issued.
struct Known {
    schema: Schema,
    far: Credential,
}

impl StatusSource for Known {
    type Error = Infallible;

    fn status(&self, _: &RegistryIdentifier, _: &Said) -> Result<Option<Status>, Infallible> {
        Ok(Some(Status::Issued))
    }
}

impl CredentialSource for Known {
    type Error = Infallible;

    fn credential(&self, _: &Said) -> Result<Option<Credential>, Infallible> {
        Ok(Some(self.far.clone()))
    }
}

impl SchemaSource for Known {
    type Error = Infallible;

    fn schema(&self, _: &Said) -> Result<Option<Schema>, Infallible> {
        Ok(Some(self.schema.clone()))
    }
}

fn inputs() -> Option<(String, Known, Credential)> {
    let fixture: Fixture = serde_json::from_str(include_str!("../fixtures/verifier-keripy/v1.json")).ok()?;
    let raw = |name: &str| {
        fixture
            .verifier
            .steps
            .iter()
            .find(|step| step.name == name)
            .map(|step| step.credential.clone())
    };
    let schema = |name: &str| {
        fixture
            .schemas
            .iter()
            .find(|read| read.name == name)
            .map(|read| read.raw.clone())
    };
    let known = Known {
        schema: Schema::parse(schema("near")?.as_bytes()).ok()?,
        far: Credential::parse(raw("issued")?.as_bytes()).ok()?,
    };
    let near = raw("chained_i2i")?;
    let credential = Credential::parse(near.as_bytes()).ok()?;
    Some((near, known, credential))
}

fn verifying(criterion: &mut Criterion) {
    let Some((near, known, credential)) = inputs() else {
        return;
    };
    criterion.bench_function("parse", |bencher| {
        bencher.iter(|| Credential::parse(black_box(near.as_bytes())));
    });
    criterion.bench_function("schema", |bencher| {
        bencher.iter(|| verify::schema(black_box(&credential), &known));
    });
    criterion.bench_function("chain", |bencher| {
        bencher.iter(|| verify::chain(black_box(&credential), &known, &known));
    });
}

criterion_group!(benches, verifying);
criterion_main!(benches);
