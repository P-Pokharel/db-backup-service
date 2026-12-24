//! Helpers for PATCH request bodies.

use serde::{Deserialize, Deserializer};

/// Lets a PATCH field tell "absent" apart from "null":
///
/// | JSON              | Value              | Meaning          |
/// |-------------------|--------------------|------------------|
/// | field missing     | `None`             | leave unchanged  |
/// | `"field": null`   | `Some(None)`       | clear it         |
/// | `"field": "x"`    | `Some(Some("x"))`  | set it           |
///
/// Use with `#[serde(default, deserialize_with = "patch::nullable")]`.
pub fn nullable<'de, T, D>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: Deserializer<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Deserialize)]
    struct Body {
        #[serde(default, deserialize_with = "nullable")]
        field: Option<Option<String>>,
    }

    #[test]
    fn absent_null_and_value_are_distinct() {
        let parse = |s: &str| serde_json::from_str::<Body>(s).unwrap().field;
        assert_eq!(parse("{}"), None);
        assert_eq!(parse(r#"{"field":null}"#), Some(None));
        assert_eq!(parse(r#"{"field":"x"}"#), Some(Some("x".into())));
    }
}
