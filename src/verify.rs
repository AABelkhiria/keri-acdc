//! Verifying a received credential: its status in its registry, the credentials it chains to
//! and, with the `json-schema` feature, its schema.
//!
//! Each check is a function over what the caller holds: a [`StatusSource`], a
//! [`CredentialSource`] and a [`SchemaSource`]. [`VerifyError::is_waiting`] tells a failure that
//! may pass later from one that never will.
//!
//! Ports keripy's `Verifier.processCredential` and `verifyChain` (`src/keri/vdr/verifying.py`).

use core::fmt;
use std::error::Error;

use keri_protocol::said::Said;
use keri_protocol::serialization::SadValue;

use crate::credential::{Credential, ISSUEE_LABEL, RegistryIdentifier, SCHEMA_LABEL};
use crate::schema::{Schema, SchemaError};

/// Field label of the SAID an edge points to; an edge's `n`.
pub const NODE_LABEL: &str = "n";
/// Field label of an edge's operator; its `o`.
pub const OPERATOR_LABEL: &str = "o";
const SAID_LABEL: &str = "d";

/// What a registry says of a credential.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Status {
    /// Issued and not revoked.
    Issued,
    /// Revoked.
    Revoked,
}

/// Where the status of credentials is known, such as the registries' transaction event logs.
pub trait StatusSource {
    /// Why a status could not be read.
    type Error: Error + Send + Sync + 'static;

    /// Returns what `registry` says of `credential`, or `None` when it says nothing yet.
    ///
    /// # Errors
    ///
    /// Returns the source's error when it cannot be read.
    fn status(&self, registry: &RegistryIdentifier, credential: &Said) -> Result<Option<Status>, Self::Error>;
}

/// Where the credentials verified before are kept.
pub trait CredentialSource {
    /// Why a credential could not be read.
    type Error: Error + Send + Sync + 'static;

    /// Returns the credential with this SAID, or `None` when it is not held.
    ///
    /// # Errors
    ///
    /// Returns the source's error when it cannot be read.
    fn credential(&self, said: &Said) -> Result<Option<Credential>, Self::Error>;
}

/// Where the schemas credentials name are kept.
pub trait SchemaSource {
    /// Why a schema could not be read.
    type Error: Error + Send + Sync + 'static;

    /// Returns the schema with this SAID, or `None` when it is not held.
    ///
    /// # Errors
    ///
    /// Returns the source's error when it cannot be read.
    fn schema(&self, said: &Said) -> Result<Option<Schema>, Self::Error>;
}

/// How an edge binds the credential it points to: keripy's operators.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EdgeOperator {
    /// `I2I`: the issuer of this credential is the issuee of the one pointed to.
    IssuerToIssuee,
    /// `NI2I`: no such binding.
    NotIssuerToIssuee,
    /// `DI2I`: the issuer is the issuee or one of its delegates.
    DelegatedIssuerToIssuee,
}

impl EdgeOperator {
    /// Reads an operator as edges write it.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "I2I" => Self::IssuerToIssuee,
            "NI2I" => Self::NotIssuerToIssuee,
            "DI2I" => Self::DelegatedIssuerToIssuee,
            _ => return None,
        })
    }
}

/// Why a credential does not verify.
#[derive(Debug)]
#[non_exhaustive]
pub enum VerifyError {
    /// The registry, or the credential's issuance in it, is not known yet.
    Unknown,
    /// The credential was revoked.
    Revoked,
    /// An edge is not a block naming the SAID of a credential.
    Edge {
        /// The edge's label.
        label: String,
    },
    /// The credential an edge points to is not held yet, or its status is not known yet.
    MissingChain {
        /// The edge's label.
        label: String,
    },
    /// The credential an edge points to was revoked.
    RevokedChain {
        /// The edge's label.
        label: String,
    },
    /// The credential an edge points to is not issued to this credential's issuer.
    Unbound {
        /// The edge's label.
        label: String,
    },
    /// The credential an edge points to is not of the schema the edge names.
    ChainSchema {
        /// The edge's label.
        label: String,
    },
    /// The edge's operator is `DI2I`, which is not supported.
    Unsupported {
        /// The edge's label.
        label: String,
    },
    /// The credential's schema is not held yet.
    MissingSchema,
    /// The schema is another or unusable, or the credential does not conform to it.
    Schema(SchemaError),
    /// A source could not be read.
    Source(Box<dyn Error + Send + Sync>),
}

impl VerifyError {
    /// Returns whether the credential may verify later, once more is known.
    #[must_use]
    pub const fn is_waiting(&self) -> bool {
        matches!(self, Self::Unknown | Self::MissingChain { .. } | Self::MissingSchema)
    }

    fn source(error: impl Error + Send + Sync + 'static) -> Self {
        Self::Source(Box::new(error))
    }
}

impl fmt::Display for VerifyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unknown => formatter.write_str("credential's status is not known"),
            Self::Revoked => formatter.write_str("credential was revoked"),
            Self::Edge { label } => write!(formatter, "edge `{label}` names no credential"),
            Self::MissingChain { label } => write!(formatter, "credential at edge `{label}` is not known"),
            Self::RevokedChain { label } => write!(formatter, "credential at edge `{label}` was revoked"),
            Self::Unbound { label } => write!(formatter, "credential at edge `{label}` is not issued to the issuer"),
            Self::ChainSchema { label } => write!(formatter, "credential at edge `{label}` is of another schema"),
            Self::Unsupported { label } => write!(formatter, "operator of edge `{label}` is not supported"),
            Self::MissingSchema => formatter.write_str("credential's schema is not known"),
            Self::Schema(source) => write!(formatter, "credential's schema does not hold: {source}"),
            Self::Source(_) => formatter.write_str("source cannot be read"),
        }
    }
}

impl Error for VerifyError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Source(source) => Some(source.as_ref()),
            Self::Schema(source) => Some(source),
            _ => None,
        }
    }
}

/// Checks that the credential's registry holds it issued and not revoked.
///
/// # Errors
///
/// Returns [`VerifyError::Unknown`], [`VerifyError::Revoked`] or [`VerifyError::Source`].
pub fn status<S: StatusSource>(credential: &Credential, statuses: &S) -> Result<(), VerifyError> {
    let found = statuses.status(credential.registry(), &credential.said());
    match found.map_err(VerifyError::source)? {
        Some(Status::Issued) => Ok(()),
        Some(Status::Revoked) => Err(VerifyError::Revoked),
        None => Err(VerifyError::Unknown),
    }
}

/// Checks every edge: the credential it points to is held, bound as the edge's operator asks,
/// of the schema the edge names, and issued and not revoked.
///
/// # Errors
///
/// Returns [`VerifyError::MissingChain`] for what may still arrive, [`VerifyError::Source`],
/// or another [`VerifyError`] naming the edge that does not hold.
pub fn chain<C, S>(credential: &Credential, credentials: &C, statuses: &S) -> Result<(), VerifyError>
where
    C: CredentialSource,
    S: StatusSource,
{
    let Some(edges) = credential.edges() else {
        return Ok(());
    };
    for (label, edge) in edges.entries() {
        if label == SAID_LABEL || label == OPERATOR_LABEL {
            continue;
        }
        let named = || label.chars().take(32).collect::<String>();
        let SadValue::Map(edge) = edge else {
            return Err(VerifyError::Edge { label: named() });
        };
        let node = edge.get_text(NODE_LABEL).and_then(|node| Said::from_qb64(node).ok());
        let node = node.ok_or_else(|| VerifyError::Edge { label: named() })?;
        let held = credentials.credential(&node).map_err(VerifyError::source)?;
        let far = held.ok_or_else(|| VerifyError::MissingChain { label: named() })?;
        let issuee = far.attributes().and_then(|block| block.get_text(ISSUEE_LABEL));
        // Without an operator, a credential with an issuee binds its issuer to it.
        let operator = edge.get_text(OPERATOR_LABEL).and_then(EdgeOperator::parse);
        let operator = operator.unwrap_or(match issuee {
            Some(_) => EdgeOperator::IssuerToIssuee,
            None => EdgeOperator::NotIssuerToIssuee,
        });
        match operator {
            EdgeOperator::NotIssuerToIssuee => {}
            EdgeOperator::DelegatedIssuerToIssuee => return Err(VerifyError::Unsupported { label: named() }),
            EdgeOperator::IssuerToIssuee => {
                let near = credential.issuer().qb64().ok();
                if issuee.is_none() || issuee != near.as_deref() {
                    return Err(VerifyError::Unbound { label: named() });
                }
            }
        }
        let named_schema = edge.get(SCHEMA_LABEL);
        if named_schema.is_some_and(|schema| schema.as_text() != far.schema().qb64().ok().as_deref()) {
            return Err(VerifyError::ChainSchema { label: named() });
        }
        let found = statuses.status(far.registry(), &far.said());
        match found.map_err(VerifyError::source)? {
            Some(Status::Issued) => {}
            Some(Status::Revoked) => return Err(VerifyError::RevokedChain { label: named() }),
            None => return Err(VerifyError::MissingChain { label: named() }),
        }
    }
    Ok(())
}

/// Checks that the credential conforms to the schema it names.
///
/// # Errors
///
/// Returns [`VerifyError::MissingSchema`], [`VerifyError::Schema`] or [`VerifyError::Source`].
#[cfg(feature = "json-schema")]
pub fn schema<S: SchemaSource>(credential: &Credential, schemas: &S) -> Result<(), VerifyError> {
    let held = schemas.schema(&credential.schema()).map_err(VerifyError::source)?;
    let held = held.ok_or(VerifyError::MissingSchema)?;
    if held.said() != credential.schema() {
        return Err(VerifyError::Schema(SchemaError::Unusable {
            reason: "not the schema asked for".to_owned(),
        }));
    }
    held.validate(credential.raw()).map_err(VerifyError::Schema)
}
