//! Strict YAML validation tracking unknown fields and dotted error paths for
//! arbitrary `serde::Deserialize` Kubernetes resource types.

use serde::Deserialize;
use serde::de::{
    DeserializeOwned, DeserializeSeed, Deserializer, EnumAccess, IntoDeserializer, MapAccess,
    SeqAccess, VariantAccess, Visitor,
};
use thiserror::Error;

enum PathSeg<'a> {
    Key(&'a str),
    Index(usize),
}

fn format_path(path: &[PathSeg<'_>]) -> String {
    let mut out = String::new();
    for seg in path {
        match seg {
            PathSeg::Key(k) => {
                if !out.is_empty() {
                    out.push('.');
                }
                out.push_str(k);
            }
            PathSeg::Index(idx) => {
                use std::fmt::Write as _;
                let _ = write!(out, "[{idx}]");
            }
        }
    }
    out
}

/// Serde [`Deserializer`] wrapper over `&serde_json::Value` that records the
/// dotted path of every field skipped via `deserialize_ignored_any`, as well as
/// the path of the first deserialization error, tracking unknown fields and
/// type errors with exact fidelity to `T`'s `Deserialize` impls (including
/// `ObjectMeta`, nested structs, enums, maps, and `FieldsV1`).
struct TrackingDeserializer<'de, 'a> {
    value: &'de serde_json::Value,
    path: &'a mut Vec<PathSeg<'de>>,
    ignored: &'a mut Vec<String>,
    error_path: &'a mut Option<String>,
}

impl<'de> Deserializer<'de> for TrackingDeserializer<'de, '_> {
    type Error = serde_json::Error;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        match self.value {
            serde_json::Value::Null => visitor.visit_unit(),
            serde_json::Value::Bool(b) => visitor.visit_bool(*b),
            serde_json::Value::Number(n) => {
                if let Some(u) = n.as_u64() {
                    visitor.visit_u64(u)
                } else if let Some(i) = n.as_i64() {
                    visitor.visit_i64(i)
                } else if let Some(f) = n.as_f64() {
                    visitor.visit_f64(f)
                } else {
                    Err(serde::de::Error::custom("unsupported JSON number"))
                }
            }
            serde_json::Value::String(s) => visitor.visit_borrowed_str(s),
            serde_json::Value::Array(items) => visitor.visit_seq(TrackingSeqAccess {
                items,
                idx: 0,
                path: self.path,
                ignored: self.ignored,
                error_path: self.error_path,
            }),
            serde_json::Value::Object(map) => visitor.visit_map(TrackingMapAccess {
                iter: map.iter(),
                pending: None,
                path: self.path,
                ignored: self.ignored,
                error_path: self.error_path,
            }),
        }
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        if self.value.is_null() {
            visitor.visit_none()
        } else {
            visitor.visit_some(self)
        }
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        visitor.visit_newtype_struct(self)
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        name: &'static str,
        variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        match self.value {
            serde_json::Value::String(s) => visitor.visit_enum(s.as_str().into_deserializer()),
            serde_json::Value::Object(map) if map.len() == 1 => {
                let (variant, value) = map.iter().next().expect("single-entry map");
                visitor.visit_enum(TrackingEnumAccess {
                    variant: variant.as_str(),
                    value,
                    path: self.path,
                    ignored: self.ignored,
                    error_path: self.error_path,
                })
            }
            _ => self.value.deserialize_enum(name, variants, visitor),
        }
    }

    fn deserialize_ignored_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.ignored.push(format_path(self.path));
        visitor.visit_unit()
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
        bytes byte_buf unit unit_struct seq tuple tuple_struct map struct identifier
    }
}

fn with_tracked_seg<'de, R, E>(
    path: &mut Vec<PathSeg<'de>>,
    error_path: &mut Option<String>,
    seg: PathSeg<'de>,
    f: impl FnOnce(&mut Vec<PathSeg<'de>>, &mut Option<String>) -> Result<R, E>,
) -> Result<R, E> {
    path.push(seg);
    let res = f(path, error_path);
    if res.is_err() && error_path.is_none() {
        *error_path = Some(format_path(path));
    }
    path.pop();
    res
}

struct TrackingSeqAccess<'de, 'a> {
    items: &'de [serde_json::Value],
    idx: usize,
    path: &'a mut Vec<PathSeg<'de>>,
    ignored: &'a mut Vec<String>,
    error_path: &'a mut Option<String>,
}

impl<'de> SeqAccess<'de> for TrackingSeqAccess<'de, '_> {
    type Error = serde_json::Error;

    fn next_element_seed<T: DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> Result<Option<T::Value>, Self::Error> {
        let Some(item) = self.items.get(self.idx) else {
            return Ok(None);
        };
        let idx = self.idx;
        self.idx += 1;
        with_tracked_seg(
            self.path,
            self.error_path,
            PathSeg::Index(idx),
            |path, error_path| {
                seed.deserialize(TrackingDeserializer {
                    value: item,
                    path,
                    ignored: self.ignored,
                    error_path,
                })
            },
        )
        .map(Some)
    }
}

struct TrackingMapAccess<'de, 'a> {
    iter: serde_json::map::Iter<'de>,
    pending: Option<(&'de str, &'de serde_json::Value)>,
    path: &'a mut Vec<PathSeg<'de>>,
    ignored: &'a mut Vec<String>,
    error_path: &'a mut Option<String>,
}

impl<'de> MapAccess<'de> for TrackingMapAccess<'de, '_> {
    type Error = serde_json::Error;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, Self::Error> {
        let Some((k, v)) = self.iter.next() else {
            return Ok(None);
        };
        self.pending = Some((k.as_str(), v));
        with_tracked_seg(
            self.path,
            self.error_path,
            PathSeg::Key(k.as_str()),
            |_, _| seed.deserialize(k.as_str().into_deserializer()),
        )
        .map(Some)
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(
        &mut self,
        seed: V,
    ) -> Result<V::Value, Self::Error> {
        let (k, v) = self
            .pending
            .take()
            .ok_or_else(|| serde::de::Error::custom("value requested before key"))?;
        with_tracked_seg(
            self.path,
            self.error_path,
            PathSeg::Key(k),
            |path, error_path| {
                seed.deserialize(TrackingDeserializer {
                    value: v,
                    path,
                    ignored: self.ignored,
                    error_path,
                })
            },
        )
    }
}

struct TrackingEnumAccess<'de, 'a> {
    variant: &'de str,
    value: &'de serde_json::Value,
    path: &'a mut Vec<PathSeg<'de>>,
    ignored: &'a mut Vec<String>,
    error_path: &'a mut Option<String>,
}

impl<'de, 'a> EnumAccess<'de> for TrackingEnumAccess<'de, 'a> {
    type Error = serde_json::Error;
    type Variant = TrackingVariantAccess<'de, 'a>;

    fn variant_seed<V: DeserializeSeed<'de>>(
        self,
        seed: V,
    ) -> Result<(V::Value, Self::Variant), Self::Error> {
        let variant = seed.deserialize(self.variant.into_deserializer())?;
        Ok((
            variant,
            TrackingVariantAccess {
                variant: self.variant,
                value: self.value,
                path: self.path,
                ignored: self.ignored,
                error_path: self.error_path,
            },
        ))
    }
}

struct TrackingVariantAccess<'de, 'a> {
    variant: &'de str,
    value: &'de serde_json::Value,
    path: &'a mut Vec<PathSeg<'de>>,
    ignored: &'a mut Vec<String>,
    error_path: &'a mut Option<String>,
}

impl<'de> VariantAccess<'de> for TrackingVariantAccess<'de, '_> {
    type Error = serde_json::Error;

    fn unit_variant(self) -> Result<(), Self::Error> {
        Deserialize::deserialize(self.value)
    }

    fn newtype_variant_seed<T: DeserializeSeed<'de>>(
        self,
        seed: T,
    ) -> Result<T::Value, Self::Error> {
        with_tracked_seg(
            self.path,
            self.error_path,
            PathSeg::Key(self.variant),
            |path, error_path| {
                seed.deserialize(TrackingDeserializer {
                    value: self.value,
                    path,
                    ignored: self.ignored,
                    error_path,
                })
            },
        )
    }

    fn tuple_variant<V: Visitor<'de>>(
        self,
        _len: usize,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        with_tracked_seg(
            self.path,
            self.error_path,
            PathSeg::Key(self.variant),
            |path, error_path| {
                TrackingDeserializer {
                    value: self.value,
                    path,
                    ignored: self.ignored,
                    error_path,
                }
                .deserialize_seq(visitor)
            },
        )
    }

    fn struct_variant<V: Visitor<'de>>(
        self,
        _fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        with_tracked_seg(
            self.path,
            self.error_path,
            PathSeg::Key(self.variant),
            |path, error_path| {
                TrackingDeserializer {
                    value: self.value,
                    path,
                    ignored: self.ignored,
                    error_path,
                }
                .deserialize_map(visitor)
            },
        )
    }
}

/// Deserializes `value` into `T` while recording the dotted paths of all
/// ignored (unknown) fields and the path of the first deserialization error.
pub fn deserialize_tracking_unknown_fields<'de, T: Deserialize<'de>>(
    value: &'de serde_json::Value,
) -> (Result<T, serde_json::Error>, Vec<String>, Option<String>) {
    let mut path = Vec::new();
    let mut ignored = Vec::new();
    let mut error_path = None;
    let result = T::deserialize(TrackingDeserializer {
        value,
        path: &mut path,
        ignored: &mut ignored,
        error_path: &mut error_path,
    });
    (result, ignored, error_path)
}

/// Validation failure returned by [`StrictYamlValidator`].
#[derive(Debug, Error, PartialEq, Eq)]
pub enum YamlValidationError {
    /// Failed to parse YAML or convert YAML to JSON.
    #[error("{0}")]
    Parse(String),
    /// Root document was not a YAML mapping.
    #[error("manifest must be a YAML mapping")]
    NotAMapping,
    /// Root mapping contained a non-string key.
    #[error("non-string top-level key")]
    NonStringTopLevelKey,
    /// `apiVersion` did not match the expected value.
    #[error("apiVersion must be `{expected}`")]
    ApiVersionMismatch {
        /// Expected `apiVersion`.
        expected: String,
        /// Actual `apiVersion`, if present and a string.
        actual: Option<String>,
    },
    /// `kind` did not match the expected value.
    #[error("kind must be `{expected}`")]
    KindMismatch {
        /// Expected `kind`.
        expected: String,
        /// Actual `kind`, if present and a string.
        actual: Option<String>,
    },
    /// Document contained an unknown field at the given dotted path.
    #[error("unknown field `{0}`")]
    UnknownField(String),
    /// Deserialization failed with optional dotted error path.
    #[error("{}", match path.as_deref().filter(|p| !p.is_empty()) {
        Some(p) => format!("{p}: {message}"),
        None => message.clone(),
    })]
    Deserialize {
        /// Dotted path where deserialization failed, if tracked.
        path: Option<String>,
        /// Underlying serde error message.
        message: String,
    },
}

/// Validates YAML/JSON Kubernetes manifests strictly against any
/// `serde::Deserialize` target type `T`, rejecting unknown fields and reporting
/// exact dotted paths.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StrictYamlValidator {
    expected_api_version: Option<String>,
    expected_kind: Option<String>,
    allowed_ignored_paths: Vec<String>,
}

impl StrictYamlValidator {
    /// Creates a validator with no `apiVersion`/`kind` constraint.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a validator requiring `apiVersion` and `kind` and allowing those
    /// two metadata fields to be ignored by types that do not deserialize them.
    #[must_use]
    pub fn for_gvk(api_version: impl Into<String>, kind: impl Into<String>) -> Self {
        Self {
            expected_api_version: Some(api_version.into()),
            expected_kind: Some(kind.into()),
            allowed_ignored_paths: vec!["apiVersion".into(), "kind".into()],
        }
    }

    /// Permits `path` to be skipped by `T`'s `Deserialize` impl without
    /// triggering [`YamlValidationError::UnknownField`].
    #[must_use]
    pub fn allow_ignored_path(mut self, path: impl Into<String>) -> Self {
        self.allowed_ignored_paths.push(path.into());
        self
    }

    /// Parses and strictly validates a single YAML document string into `T`.
    pub fn validate_yaml_str<T: DeserializeOwned>(
        &self,
        yaml: &str,
    ) -> Result<T, YamlValidationError> {
        let raw: serde_yaml_ng::Value =
            serde_yaml_ng::from_str(yaml).map_err(|e| YamlValidationError::Parse(e.to_string()))?;
        self.validate_yaml_value(raw)
    }

    /// Strictly validates a parsed `serde_yaml_ng::Value` mapping into `T`.
    pub fn validate_yaml_value<T: DeserializeOwned>(
        &self,
        raw: serde_yaml_ng::Value,
    ) -> Result<T, YamlValidationError> {
        let map = raw.as_mapping().ok_or(YamlValidationError::NotAMapping)?;
        for key in map.keys() {
            if key.as_str().is_none() {
                return Err(YamlValidationError::NonStringTopLevelKey);
            }
        }
        if let Some(expected) = &self.expected_api_version {
            let actual = raw.get("apiVersion").and_then(|v| v.as_str());
            if actual != Some(expected.as_str()) {
                return Err(YamlValidationError::ApiVersionMismatch {
                    expected: expected.clone(),
                    actual: actual.map(ToOwned::to_owned),
                });
            }
        }
        if let Some(expected) = &self.expected_kind {
            let actual = raw.get("kind").and_then(|v| v.as_str());
            if actual != Some(expected.as_str()) {
                return Err(YamlValidationError::KindMismatch {
                    expected: expected.clone(),
                    actual: actual.map(ToOwned::to_owned),
                });
            }
        }
        let raw_json: serde_json::Value = serde_yaml_ng::from_value(raw)
            .map_err(|e| YamlValidationError::Parse(e.to_string()))?;
        self.validate_json_value(&raw_json)
    }

    /// Strictly validates a `serde_json::Value` into `T`.
    pub fn validate_json_value<T: DeserializeOwned>(
        &self,
        raw: &serde_json::Value,
    ) -> Result<T, YamlValidationError> {
        let (parsed, ignored, error_path) = deserialize_tracking_unknown_fields::<T>(raw);
        if let Some(unknown) = ignored.into_iter().find(|p| {
            !self
                .allowed_ignored_paths
                .iter()
                .any(|allowed| allowed == p)
        }) {
            return Err(YamlValidationError::UnknownField(unknown));
        }
        parsed.map_err(|e| YamlValidationError::Deserialize {
            path: error_path,
            message: e.to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    #[derive(Debug, PartialEq, Deserialize)]
    struct SampleDoc {
        spec: SampleSpec,
    }

    #[derive(Debug, PartialEq, Deserialize)]
    struct SampleSpec {
        name: String,
        #[serde(default)]
        items: Vec<SampleEnum>,
        #[serde(default)]
        allowed: Option<String>,
    }

    #[derive(Debug, PartialEq, Deserialize)]
    enum SampleEnum {
        Unit,
        Newtype(u32),
        Tuple(u32, String),
        Struct { flag: bool },
    }

    #[test]
    fn tracking_deserializer_covers_all_enum_variants_and_errors() {
        let (res, ignored, err_path) =
            deserialize_tracking_unknown_fields::<SampleEnum>(&serde_json::json!("Unit"));
        assert_eq!(res.unwrap(), SampleEnum::Unit);
        assert!(ignored.is_empty());
        assert!(err_path.is_none());

        let (res, _, _) =
            deserialize_tracking_unknown_fields::<SampleEnum>(&serde_json::json!({"Unit": null}));
        assert_eq!(res.unwrap(), SampleEnum::Unit);

        let (res, _, _) = deserialize_tracking_unknown_fields::<SampleEnum>(&serde_json::json!({
            "Newtype": 7
        }));
        assert_eq!(res.unwrap(), SampleEnum::Newtype(7));

        let (res, _, _) = deserialize_tracking_unknown_fields::<SampleEnum>(&serde_json::json!({
            "Tuple": [3, "hi"]
        }));
        assert_eq!(res.unwrap(), SampleEnum::Tuple(3, "hi".into()));

        let (res, ignored, _) =
            deserialize_tracking_unknown_fields::<SampleEnum>(&serde_json::json!({
                "Struct": { "flag": true, "extra": 1 }
            }));
        assert_eq!(res.unwrap(), SampleEnum::Struct { flag: true });
        assert_eq!(ignored, vec!["Struct.extra"]);

        let (res, _, err_path) =
            deserialize_tracking_unknown_fields::<SampleEnum>(&serde_json::json!({
                "Struct": { "flag": "nope" }
            }));
        assert!(res.is_err());
        assert_eq!(err_path.as_deref(), Some("Struct.flag"));

        let (res, _, _) = deserialize_tracking_unknown_fields::<SampleEnum>(&serde_json::json!(42));
        assert!(res.is_err());
    }

    #[test]
    fn strict_yaml_validator_checks_gvk_unknowns_and_paths() {
        let validator =
            StrictYamlValidator::for_gvk("example.org/v1", "Widget").allow_ignored_path("metadata");

        let ok_yaml = r#"
apiVersion: example.org/v1
kind: Widget
metadata:
  name: w1
spec:
  name: alpha
  allowed: null
  items:
    - Unit
    - Newtype: 5
    - Tuple: [1, "a"]
    - Struct:
        flag: false
"#;
        let doc: SampleDoc = validator.validate_yaml_str(ok_yaml).expect("valid");
        assert_eq!(doc.spec.name, "alpha");
        assert_eq!(doc.spec.items.len(), 4);

        assert_eq!(
            validator
                .validate_yaml_str::<SampleDoc>("- list")
                .unwrap_err(),
            YamlValidationError::NotAMapping
        );
        assert_eq!(
            validator
                .validate_yaml_str::<SampleDoc>("123: value")
                .unwrap_err(),
            YamlValidationError::NonStringTopLevelKey
        );
        assert_eq!(
            validator
                .validate_yaml_str::<SampleDoc>(
                    "apiVersion: wrong/v1\nkind: Widget\nspec: {name: a}"
                )
                .unwrap_err(),
            YamlValidationError::ApiVersionMismatch {
                expected: "example.org/v1".into(),
                actual: Some("wrong/v1".into()),
            }
        );
        assert_eq!(
            validator
                .validate_yaml_str::<SampleDoc>(
                    "apiVersion: example.org/v1\nkind: Other\nspec: {name: a}"
                )
                .unwrap_err(),
            YamlValidationError::KindMismatch {
                expected: "Widget".into(),
                actual: Some("Other".into()),
            }
        );
        assert_eq!(
            validator
                .validate_yaml_str::<SampleDoc>(
                    "apiVersion: example.org/v1\nkind: Widget\nspec: {name: a, typo: 1}"
                )
                .unwrap_err(),
            YamlValidationError::UnknownField("spec.typo".into())
        );

        let err = validator
            .validate_yaml_str::<SampleDoc>(
                "apiVersion: example.org/v1\nkind: Widget\nspec: {name: a, items: [{Newtype: \"bad\"}]}",
            )
            .unwrap_err();
        assert!(
            err.to_string().contains("spec.items[0].Newtype"),
            "got: {err}"
        );

        let plain = StrictYamlValidator::new();
        let err = plain
            .validate_json_value::<SampleDoc>(&serde_json::json!({"spec": {"name": 1}}))
            .unwrap_err();
        assert!(err.to_string().contains("spec.name"), "got: {err}");
    }
}
