//! A credential's status and the credentials it chains to, over sources the test controls.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::error::Error;

use keri_acdc::credential::{Credential, CredentialAttributes, CredentialBuilder, RegistryIdentifier};
use keri_acdc::verify::{CredentialSource, Status, StatusSource, VerifyError, chain, status};
use keri_protocol::prefix::IdentifierPrefix;
use keri_protocol::said::Said;
use keri_protocol::serialization::{Sad, SadValue};

type Failure = Box<dyn Error>;

const AUTHORITY: &str = "EMQQpnSkgfUOgWdzQTWfrgiVHKIDAhvAZIPQ6z3EAfz1";
const ISSUER: &str = "EKvn1M6shPLnXTb47bugVJblKMuWC0TcLIePP8p98Bby";
const HOLDER: &str = "EGK216v1yguLfex4YRFnG7k1sXRjh3OKY7QqzdKsx7df";
const REGISTRY: &str = "EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao";
const FAR_SCHEMA: &str = "EFgnk_c08WmZGgv9_mpldibRuqFMTQN-rAgtD-TCOwbs";
const NEAR_SCHEMA: &str = "ENTAoj2oNBFpaniRswwPcca9W1ElEeH2V7ahw68HV4G5";

/// What the test knows: credentials by SAID and their status.
#[derive(Default)]
struct Known {
    credentials: BTreeMap<String, Credential>,
    statuses: BTreeMap<String, Status>,
}

impl Known {
    fn hold(&mut self, credential: &Credential, status: Option<Status>) -> Result<(), Failure> {
        let said = credential.said().qb64()?;
        self.credentials.insert(said.clone(), credential.clone());
        if let Some(status) = status {
            self.statuses.insert(said, status);
        }
        Ok(())
    }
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

/// A credential from `issuer`, to `issuee` when there is one, with `edges` when there are any.
fn credential(issuer: &str, subject: Option<&str>, schema: &str, edges: Option<Sad>) -> Result<Credential, Failure> {
    let mut attributes = CredentialAttributes::new("2023-08-23T15:16:07.553000+00:00".parse()?);
    if let Some(subject) = subject {
        attributes = attributes.issuee(&IdentifierPrefix::from_qb64(subject)?)?;
    }
    let builder = CredentialBuilder::new(
        IdentifierPrefix::from_qb64(issuer)?,
        RegistryIdentifier::from_qb64(REGISTRY)?,
        Said::from_qb64(schema)?,
        attributes,
    );
    Ok(match edges {
        Some(edges) => builder.edges(edges)?.build()?,
        None => builder.build()?,
    })
}

/// An edge block with one edge, `far`, to the credential, with the fields given besides `n`.
fn edges(to: &Credential, fields: &[(&str, &str)]) -> Result<Sad, Failure> {
    let mut edge = Sad::new();
    edge.insert("n", SadValue::Text(to.said().qb64()?))?;
    for (label, value) in fields {
        edge.insert(*label, SadValue::text(*value))?;
    }
    let mut block = Sad::new();
    block.insert("d", SadValue::text(""))?;
    block.insert("far", SadValue::Map(edge))?;
    Ok(block)
}

/// The far credential, issued by the authority to the issuer, and what is known with it held.
fn far(status: Option<Status>) -> Result<(Credential, Known), Failure> {
    let far = credential(AUTHORITY, Some(ISSUER), FAR_SCHEMA, None)?;
    let mut known = Known::default();
    known.hold(&far, status)?;
    Ok((far, known))
}

#[test]
fn a_credential_is_issued_revoked_or_not_known() -> Result<(), Failure> {
    let (far, mut known) = far(Some(Status::Issued))?;
    assert!(status(&far, &known).is_ok());
    known.hold(&far, Some(Status::Revoked))?;
    assert!(matches!(status(&far, &known), Err(VerifyError::Revoked)));
    let unknown = Known::default();
    let refused = status(&far, &unknown);
    assert!(matches!(&refused, Err(error @ VerifyError::Unknown) if error.is_waiting()));
    Ok(())
}

#[test]
fn a_credential_without_edges_chains_to_nothing() -> Result<(), Failure> {
    let (far, known) = far(None)?;
    assert!(chain(&far, &known, &known).is_ok());
    Ok(())
}

#[test]
fn an_edge_holds_when_the_far_credential_is_held_bound_and_issued() -> Result<(), Failure> {
    let (far, known) = far(Some(Status::Issued))?;
    for fields in [
        &[][..],
        &[("s", FAR_SCHEMA)],
        &[("o", "I2I")],
        &[("o", "NI2I"), ("s", FAR_SCHEMA)],
    ] {
        let near = credential(ISSUER, Some(HOLDER), NEAR_SCHEMA, Some(edges(&far, fields)?))?;
        assert!(chain(&near, &known, &known).is_ok(), "{fields:?}");
    }
    Ok(())
}

#[test]
fn an_edge_waits_for_the_far_credential_and_its_status() -> Result<(), Failure> {
    let (far, known) = far(None)?;
    let near = credential(ISSUER, Some(HOLDER), NEAR_SCHEMA, Some(edges(&far, &[])?))?;
    let nothing = Known::default();
    for sources in [&nothing, &known] {
        let refused = chain(&near, sources, sources);
        assert!(
            matches!(&refused, Err(error @ VerifyError::MissingChain { label }) if label == "far" && error.is_waiting())
        );
    }
    Ok(())
}

#[test]
fn an_edge_to_a_revoked_credential_does_not_hold() -> Result<(), Failure> {
    let (far, known) = far(Some(Status::Revoked))?;
    let near = credential(ISSUER, Some(HOLDER), NEAR_SCHEMA, Some(edges(&far, &[])?))?;
    let refused = chain(&near, &known, &known);
    assert!(matches!(&refused, Err(error @ VerifyError::RevokedChain { .. }) if !error.is_waiting()));
    Ok(())
}

#[test]
fn an_edge_binds_the_issuer_to_the_far_credentials_issuee() -> Result<(), Failure> {
    let (far, known) = far(Some(Status::Issued))?;
    // Another issuer than the one the far credential was issued to.
    let stranger = credential(HOLDER, Some(AUTHORITY), NEAR_SCHEMA, Some(edges(&far, &[])?))?;
    assert!(matches!(
        chain(&stranger, &known, &known),
        Err(VerifyError::Unbound { .. })
    ));
    let unbound = credential(
        HOLDER,
        Some(AUTHORITY),
        NEAR_SCHEMA,
        Some(edges(&far, &[("o", "NI2I")])?),
    )?;
    assert!(chain(&unbound, &known, &known).is_ok());
    // A far credential issued to nobody binds nobody, unless the edge asks.
    let open = credential(AUTHORITY, None, FAR_SCHEMA, None)?;
    let mut known = Known::default();
    known.hold(&open, Some(Status::Issued))?;
    let near = credential(ISSUER, Some(HOLDER), NEAR_SCHEMA, Some(edges(&open, &[])?))?;
    assert!(chain(&near, &known, &known).is_ok());
    let asking = credential(ISSUER, Some(HOLDER), NEAR_SCHEMA, Some(edges(&open, &[("o", "I2I")])?))?;
    assert!(matches!(
        chain(&asking, &known, &known),
        Err(VerifyError::Unbound { .. })
    ));
    Ok(())
}

#[test]
fn an_edge_names_the_far_credentials_schema() -> Result<(), Failure> {
    let (far, known) = far(Some(Status::Issued))?;
    let near = credential(
        ISSUER,
        Some(HOLDER),
        NEAR_SCHEMA,
        Some(edges(&far, &[("s", NEAR_SCHEMA)])?),
    )?;
    assert!(matches!(
        chain(&near, &known, &known),
        Err(VerifyError::ChainSchema { .. })
    ));
    Ok(())
}

#[test]
fn an_edge_that_names_no_credential_or_delegates_is_refused() -> Result<(), Failure> {
    let (far, known) = far(Some(Status::Issued))?;
    let delegated = credential(ISSUER, Some(HOLDER), NEAR_SCHEMA, Some(edges(&far, &[("o", "DI2I")])?))?;
    assert!(matches!(
        chain(&delegated, &known, &known),
        Err(VerifyError::Unsupported { .. })
    ));
    let mut block = Sad::new();
    block.insert("far", SadValue::text("a credential"))?;
    let flat = credential(ISSUER, Some(HOLDER), NEAR_SCHEMA, Some(block))?;
    assert!(matches!(chain(&flat, &known, &known), Err(VerifyError::Edge { .. })));
    let mut edge = Sad::new();
    edge.insert("s", SadValue::text(FAR_SCHEMA))?;
    let mut block = Sad::new();
    block.insert("far", SadValue::Map(edge))?;
    let nameless = credential(ISSUER, Some(HOLDER), NEAR_SCHEMA, Some(block))?;
    assert!(matches!(
        chain(&nameless, &known, &known),
        Err(VerifyError::Edge { .. })
    ));
    Ok(())
}
