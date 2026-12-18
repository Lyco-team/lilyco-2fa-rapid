use alloc::string::String;
use core::num::NonZeroU16;
use serde::{Deserialize, Serialize};

use crate::{FieldError, Resource, validate_text};

/// A personal information entry, stored per owner in the rapid records table.
#[derive(Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Model {
    pub name: String,
    pub notes: String,
}

impl Resource for Model {
    const COLLECTION: &'static str = "entries";

    fn validate(&self, max_text_bytes: NonZeroU16) -> Result<(), FieldError> {
        validate_text("name", &self.name, max_text_bytes)
    }
}
