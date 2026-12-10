//! What a schema may ask for, and what `verify::schema` makes of the schema it is handed.
#![cfg(feature = "json-schema")]

use std::convert::Infallible;
use std::error::Error;

use keri_acdc::credential::{
    Credential, CredentialAttributes, CredentialBuilder, DIGEST_ALGORITHM, RegistryIdentifier,
};
use keri_acdc::schema::{SCHEMA_SAID_LABEL, Schema, SchemaError};
use keri_acdc::verify::{self, SchemaSource, VerifyError};
use keri_protocol::prefix::IdentifierPrefix;
use keri_protocol::said::Said;
use keri_protocol::serialization::Sad;

type Failure = Box<dyn Error>;

const ISSUER: &str = "EKvn1M6shPLnXTb47bugVJblKMuWC0TcLIePP8p98Bby";
const REGISTRY: &str = "EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao";

/// The schema with these fields besides `$id`, under its SAID.
fn schema(fields: &str) -> Result<Schema, Failure> {
    let blank = Sad::from_json_bytes(format!(r#"{{"$id":"",{fields}}}"#).as_bytes())?;
    let said = Said::compute(&blank, DIGEST_ALGORITHM, SCHEMA_SAID_LABEL)?;
    Ok(Schema::parse(&said.sad().to_json_bytes()?)?)
}

fn credential(of: &Schema) -> Result<Credential, Failure> {
    let attributes =
        CredentialAttributes::new("2023-08-23T15:16:07.553000+00:00".parse()?).text("LEI", "5493001KJTIIGC8Y1R17")?;
    let builder = CredentialBuilder::new(
        IdentifierPrefix::from_qb64(ISSUER)?,
        RegistryIdentifier::from_qb64(REGISTRY)?,
        of.said(),
        attributes,
    );
    Ok(builder.build()?)
}

/// Hands back the same schema whatever is asked for.
struct Always(Option<Schema>);

impl SchemaSource for Always {
    type Error = Infallible;

    fn schema(&self, _: &Said) -> Result<Option<Schema>, Infallible> {
        Ok(self.0.clone())
    }
}

#[test]
fn a_reference_to_another_document_is_not_followed() -> Result<(), Failure> {
    let remote = schema(r#""type":"object","properties":{"a":{"$ref":"http://127.0.0.1:9/elsewhere"}}"#)?;
    assert!(matches!(
        remote.validate(br#"{"a":1}"#),
        Err(SchemaError::Unusable { .. })
    ));
    let local =
        schema(r##""type":"object","properties":{"a":{"$ref":"#/$defs/a"}},"$defs":{"a":{"type":"integer"}}"##)?;
    assert!(local.validate(br#"{"a":1}"#).is_ok());
    assert!(matches!(
        local.validate(br#"{"a":"1"}"#),
        Err(SchemaError::Invalid { .. })
    ));
    Ok(())
}

#[test]
fn a_pattern_that_needs_backtracking_is_refused() -> Result<(), Failure> {
    let plain = schema(r#""type":"string","pattern":"^[A-Z0-9]{20}$""#)?;
    assert!(plain.validate(br#""5493001KJTIIGC8Y1R17""#).is_ok());
    assert!(plain.validate(br#""5493""#).is_err());
    let looking = schema(r#""type":"string","pattern":"^(?=a)a+$""#)?;
    assert!(matches!(
        looking.validate(br#""aaa""#),
        Err(SchemaError::Unusable { .. })
    ));
    Ok(())
}

#[test]
fn a_refusal_names_the_place_and_not_the_value() -> Result<(), Failure> {
    let closed =
        schema(r#""type":"object","properties":{"a":{"type":"object","properties":{"LEI":{"type":"integer"}}}}"#)?;
    let refused = closed.validate(br#"{"a":{"LEI":"a secret"}}"#);
    let Err(SchemaError::Invalid { at, rule }) = &refused else {
        return Err("accepted".into());
    };
    assert_eq!(
        (at.as_str(), rule.as_str()),
        ("/a/LEI", "/properties/a/properties/LEI/type")
    );
    let said = SchemaError::Invalid {
        at: at.clone(),
        rule: rule.clone(),
    }
    .to_string();
    assert!(!said.contains("secret"), "{said}");
    Ok(())
}

#[test]
fn a_credential_waits_for_its_schema_and_takes_no_other() -> Result<(), Failure> {
    let open = schema(r#""type":"object""#)?;
    let credential = credential(&open)?;
    assert!(verify::schema(&credential, &Always(Some(open))).is_ok());
    let missing = verify::schema(&credential, &Always(None));
    assert!(matches!(&missing, Err(error @ VerifyError::MissingSchema) if error.is_waiting()));
    let other = schema(r#""type":"object","title":"another""#)?;
    let refused = verify::schema(&credential, &Always(Some(other)));
    assert!(matches!(&refused, Err(error @ VerifyError::Schema(_)) if !error.is_waiting()));
    let closed = schema(r#""type":"object","required":["e"]"#)?;
    let refused = verify::schema(&self::credential(&closed)?, &Always(Some(closed)));
    assert!(matches!(refused, Err(VerifyError::Schema(SchemaError::Invalid { .. }))));
    Ok(())
}
