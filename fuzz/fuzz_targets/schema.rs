#![no_main]

//! Fuzzes reading a schema and checking JSON against it: nothing panics, and a schema that is
//! read carries the SAID its `$id` claims.

use keri_acdc::credential::DIGEST_ALGORITHM;
use keri_acdc::schema::{SCHEMA_SAID_LABEL, Schema};
use keri_protocol::said::Said;
use keri_protocol::serialization::Sad;
use libfuzzer_sys::fuzz_target;

const BASE: &[u8] = br##"{"$id":"","$schema":"http://json-schema.org/draft-07/schema#","type":"object","properties":{"v":{"type":"string"},"a":{"oneOf":[{"type":"string"},{"$ref":"#/$defs/a"}]}},"required":["v","a"],"additionalProperties":false,"$defs":{"a":{"type":"object","properties":{"LEI":{"type":"string","minLength":20,"pattern":"^[A-Z0-9]+$"}},"required":["LEI"]}}}"##;
const VALUE: &[u8] = br#"{"v":"ACDC10JSON000197_","a":{"LEI":"5493001KJTIIGC8Y1R17"}}"#;

/// The schema with these fields, under its SAID.
fn schema(blank: &[u8]) -> Option<Schema> {
    let fields = Sad::from_json_bytes(blank).ok()?;
    let said = Said::compute(&fields, DIGEST_ALGORITHM, SCHEMA_SAID_LABEL).ok()?;
    Schema::parse(&said.sad().to_json_bytes().ok()?).ok()
}

fuzz_target!(|data: &[u8]| {
    if let Ok(read) = Schema::parse(data) {
        assert_eq!(
            read.fields().get_text(SCHEMA_SAID_LABEL),
            read.said().qb64().ok().as_deref()
        );
        let _ = read.validate(VALUE);
    }
    let base = schema(BASE);
    assert!(base.as_ref().is_some_and(|base| base.validate(VALUE).is_ok()));
    if let Some(base) = base {
        let _ = base.validate(data);
    }
    // A schema of the bytes given.
    let mut blank = br#"{"$id":"","#.to_vec();
    blank.extend_from_slice(data);
    blank.push(b'}');
    if let Some(made) = schema(&blank) {
        let _ = made.validate(VALUE);
        let _ = made.validate(data);
    }
});
