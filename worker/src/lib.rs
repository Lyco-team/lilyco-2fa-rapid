#![forbid(unsafe_code)]

use std::{collections::BTreeMap, num::NonZeroU16};

use app_core::Resource;
use schemars::JsonSchema;
use wasm_bindgen::prelude::*;

type Check = fn(&str, NonZeroU16) -> Result<String, String>;

#[derive(Default)]
struct Registry {
    schemas: BTreeMap<&'static str, schemars::Schema>,
    checks: BTreeMap<&'static str, Check>,
}

fn validate<T: Resource>(input: &str, limit: NonZeroU16) -> Result<String, String> {
    let model: T = serde_json::from_str(input).map_err(|_| "Invalid resource fields")?;
    model.validate(limit).map_err(|error| error.to_string())?;
    serde_json::to_string(&model).map_err(|_| "Cannot serialize resource".into())
}

impl Registry {
    fn register<T: Resource + JsonSchema>(&mut self) -> Result<(), String> {
        if self.checks.insert(T::COLLECTION, validate::<T>).is_some() {
            return Err(format!("Duplicate resource: {}", T::COLLECTION));
        }
        self.schemas.insert(T::COLLECTION, schemars::schema_for!(T));
        Ok(())
    }
}

#[wasm_bindgen]
pub struct Resources(Registry);

#[wasm_bindgen]
impl Resources {
    #[wasm_bindgen(constructor)]
    pub fn load() -> Result<Resources, String> {
        let mut registry = Registry::default();
        app_core::register_resources!(registry);
        Ok(Self(registry))
    }

    pub fn schemas(&self) -> Result<String, String> {
        serde_json::to_string(&self.0.schemas).map_err(|e| e.to_string())
    }

    pub fn check(&self, collection: &str, input: &str, limit: u16) -> Result<String, String> {
        let check = self.0.checks.get(collection).ok_or("Unknown resource")?;
        check(input, NonZeroU16::new(limit).ok_or("Invalid text limit")?)
    }
}
