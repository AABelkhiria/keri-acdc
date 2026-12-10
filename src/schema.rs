//! The schema a credential names: a JSON Schema whose `$id` is its SAID.
//!
//! Ports keripy's `Schemer` (`src/keri/core/scheming.py`).

use core::fmt;
use std::error::Error;

use keri_protocol::said::{Said, SaidError, SaidVerification};
use keri_protocol::serialization::{Sad, SadError};

/// Field label of a schema's SAID.
pub const SCHEMA_SAID_LABEL: &str = "$id";

/// A JSON Schema whose `$id` is verified to be its SAID.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Schema {
    said: Said,
    fields: Sad,
}

impl Schema {
    /// Reads a schema from JSON and verifies its `$id`.
    ///
    /// # Errors
    ///
    /// Returns [`SchemaError::Json`] for bytes that are not a JSON object and
    /// [`SchemaError::Said`] when `$id` is not the schema's SAID.
    pub fn parse(raw: &[u8]) -> Result<Self, SchemaError> {
        let fields = Sad::from_json_bytes(raw).map_err(|source| SchemaError::Json(Box::new(source)))?;
        let claimed = fields.get_text(SCHEMA_SAID_LABEL).unwrap_or_default();
        let said = Said::from_qb64(claimed).map_err(SchemaError::said)?;
        said.verify(&fields, SCHEMA_SAID_LABEL, SaidVerification::label_only())
            .map_err(SchemaError::said)?;
        Ok(Self { said, fields })
    }

    /// Returns the schema's SAID.
    #[must_use]
    pub const fn said(&self) -> Said {
        self.said
    }

    /// Returns the schema's fields.
    #[must_use]
    pub const fn fields(&self) -> &Sad {
        &self.fields
    }

    /// Checks that `json` conforms to the schema.
    ///
    /// References to other documents are not followed, `format` is not asserted, and patterns
    /// are matched in linear time.
    ///
    /// # Errors
    ///
    /// Returns [`SchemaError::Unusable`] for the schema, [`SchemaError::NotJson`] for `json`,
    /// and [`SchemaError::Invalid`] for the first place `json` does not conform.
    #[cfg(feature = "json-schema")]
    pub fn validate(&self, json: &[u8]) -> Result<(), SchemaError> {
        let unusable = |reason: &dyn fmt::Display| SchemaError::Unusable {
            reason: shortened(&reason.to_string()),
        };
        let own = self
            .fields
            .to_json_bytes()
            .map_err(|source| SchemaError::Json(Box::new(source)))?;
        let schema: serde_json::Value = serde_json::from_slice(&own).map_err(|error| unusable(&error))?;
        let instance: serde_json::Value = serde_json::from_slice(json).map_err(|_| SchemaError::NotJson)?;
        let validator = jsonschema::options()
            .should_validate_formats(false)
            .with_pattern_options(jsonschema::PatternOptions::regex())
            .build(&schema)
            .map_err(|error| unusable(&error.masked()))?;
        validator.validate(&instance).map_err(|error| SchemaError::Invalid {
            at: shortened(error.instance_path().as_str()),
            rule: shortened(error.schema_path().as_str()),
        })
    }
}

/// At most 128 characters of `text`.
#[cfg(feature = "json-schema")]
fn shortened(text: &str) -> String {
    text.chars().take(128).collect()
}

/// Why a schema cannot be read or used, or JSON does not conform to it.
#[derive(Debug)]
#[non_exhaustive]
pub enum SchemaError {
    /// The schema is not one JSON object.
    Json(Box<SadError>),
    /// The schema's `$id` is missing or is not its SAID.
    Said(Box<SaidError>),
    /// The schema is not a valid JSON Schema, or needs what is not supported.
    Unusable {
        /// What is wrong with it.
        reason: String,
    },
    /// What was to be validated is not JSON.
    NotJson,
    /// The JSON does not conform.
    Invalid {
        /// JSON pointer to the value that does not conform.
        at: String,
        /// JSON pointer to the schema keyword it breaks.
        rule: String,
    },
}

impl SchemaError {
    fn said(source: SaidError) -> Self {
        Self::Said(Box::new(source))
    }
}

impl fmt::Display for SchemaError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json(source) => write!(formatter, "schema is not a JSON object: {source}"),
            Self::Said(source) => write!(formatter, "schema's `$id` is not its SAID: {source}"),
            Self::Unusable { reason } => write!(formatter, "schema cannot be used: {reason}"),
            Self::NotJson => formatter.write_str("not JSON"),
            Self::Invalid { at, rule } => write!(formatter, "value at `{at}` breaks the schema's `{rule}`"),
        }
    }
}

impl Error for SchemaError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Json(source) => Some(source),
            Self::Said(source) => Some(source),
            Self::Unusable { .. } | Self::NotJson | Self::Invalid { .. } => None,
        }
    }
}
