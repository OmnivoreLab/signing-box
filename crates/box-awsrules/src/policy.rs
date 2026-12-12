//! AWS policy documents: normalization and template rendering.
//!
//! The box compares every policy it reads with a template built into its image (so covered by
//! PCR0), rendered with values from the image configuration and the activation. Comparison is
//! equality after normalization; nothing else is tolerated.
//!
//! Normalization removes only differences AWS itself treats as meaningless:
//! - `Statement` as one object or an array of objects;
//! - `Action`, `NotAction`, `Resource`, `NotResource`, principal values and condition values as a
//!   single string or an array of strings (arrays are sorted; duplicates are kept, so they differ);
//! - statement order, object key order and whitespace.
//!
//! Case, `Sid`s, extra statements, extra actions and extra conditions all count as differences.

use pb_formats::canonical::canonical_bytes;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyError {
    /// Not JSON, or not a policy document.
    Malformed(&'static str),
    /// A template placeholder has no value, or a list value is used inside a longer string.
    Template(String),
    /// A value no placeholder of the template uses (FORMATS §43 item 2), named.
    Unused(String),
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "policy: {self:?}")
    }
}

impl std::error::Error for PolicyError {}

const LIST_KEYS: [&str; 4] = ["Action", "NotAction", "Resource", "NotResource"];

fn string_list(v: &Value, what: &'static str) -> Result<Value, PolicyError> {
    let mut items: Vec<String> = match v {
        Value::String(s) => vec![s.clone()],
        Value::Array(a) => a
            .iter()
            .map(|x| {
                x.as_str()
                    .map(str::to_owned)
                    .ok_or(PolicyError::Malformed(what))
            })
            .collect::<Result<_, _>>()?,
        _ => return Err(PolicyError::Malformed(what)),
    };
    if items.is_empty() {
        return Err(PolicyError::Malformed(what));
    }
    items.sort();
    Ok(Value::Array(items.into_iter().map(Value::String).collect()))
}

/// Condition values may be strings, booleans or integers in JSON; AWS compares them as strings.
fn condition_list(v: &Value) -> Result<Value, PolicyError> {
    let one = |x: &Value| match x {
        Value::String(s) => Ok(s.clone()),
        Value::Bool(b) => Ok(b.to_string()),
        Value::Number(n) if n.is_i64() || n.is_u64() => Ok(n.to_string()),
        _ => Err(PolicyError::Malformed("condition value")),
    };
    let mut items: Vec<String> = match v {
        Value::Array(a) => a.iter().map(one).collect::<Result<_, _>>()?,
        x => vec![one(x)?],
    };
    if items.is_empty() {
        return Err(PolicyError::Malformed("condition value"));
    }
    items.sort();
    Ok(Value::Array(items.into_iter().map(Value::String).collect()))
}

fn normalize_statement(s: &Value) -> Result<Value, PolicyError> {
    let obj = s
        .as_object()
        .ok_or(PolicyError::Malformed("statement not an object"))?;
    let mut out = Map::new();
    for (k, v) in obj {
        let nv = if LIST_KEYS.contains(&k.as_str()) {
            string_list(v, "action/resource list")?
        } else if k == "Principal" || k == "NotPrincipal" {
            match v {
                Value::String(s) if s == "*" => v.clone(),
                Value::Object(p) => {
                    let mut m = Map::new();
                    for (pk, pv) in p {
                        m.insert(pk.clone(), string_list(pv, "principal")?);
                    }
                    Value::Object(m)
                }
                _ => return Err(PolicyError::Malformed("principal")),
            }
        } else if k == "Condition" {
            let ops = v.as_object().ok_or(PolicyError::Malformed("condition"))?;
            let mut m = Map::new();
            for (op, keys) in ops {
                let keys = keys
                    .as_object()
                    .ok_or(PolicyError::Malformed("condition operator"))?;
                let mut km = Map::new();
                for (ck, cv) in keys {
                    km.insert(ck.clone(), condition_list(cv)?);
                }
                m.insert(op.clone(), Value::Object(km));
            }
            Value::Object(m)
        } else {
            v.clone()
        };
        out.insert(k.clone(), nv);
    }
    Ok(Value::Object(out))
}

/// Normalize a policy document (key policy, role policy, trust policy).
pub fn normalize(doc: &Value) -> Result<Value, PolicyError> {
    let obj = doc
        .as_object()
        .ok_or(PolicyError::Malformed("policy not an object"))?;
    let mut out = Map::new();
    for (k, v) in obj {
        if k == "Statement" {
            let stmts: Vec<&Value> = match v {
                Value::Array(a) => a.iter().collect(),
                Value::Object(_) => vec![v],
                _ => return Err(PolicyError::Malformed("Statement")),
            };
            if stmts.is_empty() {
                return Err(PolicyError::Malformed("Statement"));
            }
            let mut norm = stmts
                .into_iter()
                .map(normalize_statement)
                .collect::<Result<Vec<_>, _>>()?;
            // Statement order is meaningless: sort by canonical bytes.
            norm.sort_by_cached_key(|s| canonical_bytes(s).unwrap_or_default());
            out.insert(k.clone(), Value::Array(norm));
        } else {
            out.insert(k.clone(), v.clone());
        }
    }
    if !out.contains_key("Statement") {
        return Err(PolicyError::Malformed("no Statement"));
    }
    Ok(Value::Object(out))
}

/// Parse and normalize a policy given as JSON text (as KMS and IAM return it, IAM URL-decoded).
pub fn normalize_str(doc: &str) -> Result<Value, PolicyError> {
    normalize(&parse_strict(doc)?)
}

/// Parse JSON refusing duplicate object keys at any depth. serde_json keeps the last duplicate,
/// while AWS might enforce another, so the box must never compare a document whose meaning
/// depends on that choice.
pub fn parse_strict(doc: &str) -> Result<Value, PolicyError> {
    let mut de = serde_json::Deserializer::from_str(doc);
    let v = serde::Deserialize::deserialize(&mut de).map(|StrictValue(v)| v);
    match (v, de.end()) {
        (Ok(v), Ok(())) => Ok(v),
        (Err(e), _) if e.to_string().starts_with(DUPLICATE) => {
            Err(PolicyError::Malformed("duplicate JSON key"))
        }
        _ => Err(PolicyError::Malformed("not JSON")),
    }
}

const DUPLICATE: &str = "duplicate key";

struct StrictValue(Value);

impl<'de> serde::Deserialize<'de> for StrictValue {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(StrictVisitor).map(StrictValue)
    }
}

struct StrictVisitor;

impl<'de> serde::de::Visitor<'de> for StrictVisitor {
    type Value = Value;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JSON")
    }
    fn visit_bool<E>(self, b: bool) -> Result<Value, E> {
        Ok(Value::Bool(b))
    }
    fn visit_i64<E>(self, n: i64) -> Result<Value, E> {
        Ok(Value::from(n))
    }
    fn visit_u64<E>(self, n: u64) -> Result<Value, E> {
        Ok(Value::from(n))
    }
    fn visit_f64<E>(self, n: f64) -> Result<Value, E> {
        Ok(Value::from(n))
    }
    fn visit_str<E>(self, s: &str) -> Result<Value, E> {
        Ok(Value::String(s.to_owned()))
    }
    fn visit_string<E>(self, s: String) -> Result<Value, E> {
        Ok(Value::String(s))
    }
    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_none<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut a: A) -> Result<Value, A::Error> {
        let mut out = Vec::new();
        while let Some(StrictValue(v)) = a.next_element()? {
            out.push(v);
        }
        Ok(Value::Array(out))
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut a: A) -> Result<Value, A::Error> {
        let mut out = Map::new();
        while let Some(k) = a.next_key::<String>()? {
            let StrictValue(v) = a.next_value()?;
            if out.contains_key(&k) {
                return Err(serde::de::Error::custom(format!("{DUPLICATE} {k:?}")));
            }
            out.insert(k, v);
        }
        Ok(Value::Object(out))
    }
}

/// Canonical bytes of a normalized policy (FORMATS §1 canonical JSON).
pub fn canonical(v: &Value) -> Result<Vec<u8>, PolicyError> {
    canonical_bytes(v).map_err(|_| PolicyError::Malformed("not canonicalizable (floats?)"))
}

/// SHA-256 (hex) of the canonical normalized policy, for read-outs and error messages.
pub fn digest(v: &Value) -> Result<String, PolicyError> {
    Ok(hex::encode(Sha256::digest(canonical(v)?)))
}

/// A template value: one string, or a list that replaces a whole-string placeholder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Var {
    One(String),
    Many(Vec<String>),
}

/// Values for `{name}` placeholders.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Vars(pub BTreeMap<String, Var>);

impl Vars {
    pub fn one(mut self, k: &str, v: impl Into<String>) -> Self {
        self.0.insert(k.into(), Var::One(v.into()));
        self
    }
    pub fn many(mut self, k: &str, v: Vec<String>) -> Self {
        self.0.insert(k.into(), Var::Many(v));
        self
    }
}

fn substitute<'t>(
    s: &'t str,
    vars: &Vars,
    used: &mut BTreeSet<&'t str>,
) -> Result<Value, PolicyError> {
    // Whole-string placeholder: may expand to a list.
    if let Some(name) = s.strip_prefix('{').and_then(|r| r.strip_suffix('}')) {
        if !name.contains(['{', '}']) {
            used.insert(name);
            return match vars.0.get(name) {
                Some(Var::One(v)) => Ok(Value::String(v.clone())),
                Some(Var::Many(v)) => {
                    Ok(Value::Array(v.iter().cloned().map(Value::String).collect()))
                }
                None => Err(PolicyError::Template(format!("no value for {{{name}}}"))),
            };
        }
    }
    // Embedded placeholders: single values only.
    let mut out = String::new();
    let mut rest = s;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let close = rest[open..]
            .find('}')
            .ok_or_else(|| PolicyError::Template(format!("unclosed placeholder in {s:?}")))?
            + open;
        let name = &rest[open + 1..close];
        used.insert(name);
        match vars.0.get(name) {
            Some(Var::One(v)) => out.push_str(v),
            Some(Var::Many(_)) => {
                return Err(PolicyError::Template(format!(
                    "list {{{name}}} inside a string"
                )))
            }
            None => return Err(PolicyError::Template(format!("no value for {{{name}}}"))),
        }
        rest = &rest[close + 1..];
    }
    out.push_str(rest);
    Ok(Value::String(out))
}

fn render_value<'t>(
    v: &'t Value,
    vars: &Vars,
    used: &mut BTreeSet<&'t str>,
) -> Result<Value, PolicyError> {
    Ok(match v {
        Value::String(s) => substitute(s, vars, used)?,
        Value::Array(a) => Value::Array(
            a.iter()
                .map(|x| render_value(x, vars, used))
                .collect::<Result<_, _>>()?,
        ),
        Value::Object(o) => {
            let mut m = Map::new();
            for (k, x) in o {
                if k.contains(['{', '}']) {
                    return Err(PolicyError::Template(format!("placeholder in key {k:?}")));
                }
                m.insert(k.clone(), render_value(x, vars, used)?);
            }
            Value::Object(m)
        }
        other => other.clone(),
    })
}

/// Render a template (JSON text with `{name}` placeholders in string values) and normalize it.
/// Values are inserted after parsing, so they can never change the JSON structure. Values must
/// not contain braces. Every value must be used by at least one placeholder (FORMATS §43 item 2):
/// a template that lost a placeholder fails here instead of rendering without it.
pub fn render(template: &str, vars: &Vars) -> Result<Value, PolicyError> {
    for (k, v) in &vars.0 {
        let bad = match v {
            Var::One(s) => s.contains(['{', '}']),
            Var::Many(l) => l.iter().any(|s| s.contains(['{', '}'])) || l.is_empty(),
        };
        if bad {
            return Err(PolicyError::Template(format!("bad value for {{{k}}}")));
        }
    }
    let t: Value =
        parse_strict(template).map_err(|_| PolicyError::Malformed("template not JSON"))?;
    let mut used = BTreeSet::new();
    let rendered = render_value(&t, vars, &mut used)?;
    if let Some(k) = vars.0.keys().find(|k| !used.contains(k.as_str())) {
        return Err(PolicyError::Unused(format!("no placeholder uses {{{k}}}")));
    }
    normalize(&rendered)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn n(v: Value) -> Value {
        normalize(&v).unwrap()
    }

    const BASE: &str = r#"{"Version":"2012-10-17","Statement":[
        {"Sid":"Admin","Effect":"Allow","Principal":{"AWS":"arn:aws:iam::111:root"},"Action":["kms:DescribeKey","kms:GetKeyPolicy"],"Resource":"*"},
        {"Sid":"BoxOnly","Effect":"Allow","Principal":{"AWS":"arn:aws:iam::111:role/pb-box"},"Action":["kms:Decrypt","kms:GenerateDataKey"],"Resource":"*",
         "Condition":{"StringEqualsIgnoreCase":{"kms:RecipientAttestation:PCR0":["aa","bb"],"kms:EncryptionContext:pb:pcr0":["aa","bb"]}}}]}"#;

    // Normalization: the forms AWS treats as equal compare equal.
    #[test]
    fn equivalent_forms_compare_equal() {
        let a = normalize_str(BASE).unwrap();
        let b = n(json!({"Statement":[
            {"Resource":["*"],"Condition":{"StringEqualsIgnoreCase":{"kms:EncryptionContext:pb:pcr0":["bb","aa"],"kms:RecipientAttestation:PCR0":["bb","aa"]}},
             "Action":["kms:GenerateDataKey","kms:Decrypt"],"Principal":{"AWS":["arn:aws:iam::111:role/pb-box"]},"Effect":"Allow","Sid":"BoxOnly"},
            {"Sid":"Admin","Effect":"Allow","Principal":{"AWS":"arn:aws:iam::111:root"},"Action":["kms:GetKeyPolicy","kms:DescribeKey"],"Resource":"*"}],
            "Version":"2012-10-17"}));
        assert_eq!(canonical(&a).unwrap(), canonical(&b).unwrap());
        assert_eq!(digest(&a).unwrap(), digest(&b).unwrap());
        // A single statement object equals a one-element array.
        let one = json!({"Version":"2012-10-17","Statement":{"Effect":"Deny","Principal":"*","Action":"kms:Encrypt","Resource":"*"}});
        let arr = json!({"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*","Action":["kms:Encrypt"],"Resource":["*"]}]});
        assert_eq!(n(one), n(arr));
        // Scalar condition values compare as strings.
        let b1 = json!({"Statement":[{"Effect":"Deny","Action":"s3:*","Resource":"*","Condition":{"Bool":{"aws:SecureTransport":false}}}]});
        let b2 = json!({"Statement":[{"Effect":"Deny","Action":"s3:*","Resource":"*","Condition":{"Bool":{"aws:SecureTransport":["false"]}}}]});
        assert_eq!(n(b1), n(b2));
    }

    // Every real difference stays a difference.
    #[test]
    fn real_differences_remain() {
        let base = normalize_str(BASE).unwrap();
        let variants = [
            BASE.replace("kms:GetKeyPolicy", "kms:PutKeyPolicy"),
            BASE.replace(r#""kms:Decrypt","kms:GenerateDataKey""#, r#""kms:*""#),
            BASE.replace(
                r#""Effect":"Allow","Principal":{"AWS":"arn:aws:iam::111:role/pb-box"}"#,
                r#""Effect":"Allow","Principal":"*""#,
            ),
            BASE.replace(
                r#"["aa","bb"],"kms:EncryptionContext"#,
                r#"["aa","bb","cc"],"kms:EncryptionContext"#,
            ),
            BASE.replace(r#","kms:EncryptionContext:pb:pcr0":["aa","bb"]"#, ""),
            BASE.replace("StringEqualsIgnoreCase", "StringLike"),
            BASE.replace(r#""Sid":"Admin""#, r#""Sid":"Admin2""#),
            BASE.replace("kms:DescribeKey", "KMS:DescribeKey"),
            BASE.replace(
                r#""kms:DescribeKey","kms:GetKeyPolicy""#,
                r#""kms:DescribeKey","kms:DescribeKey","kms:GetKeyPolicy""#,
            ),
            {
                // One extra statement appended to the Statement array (its closing "]}" is the last one).
                let end = BASE.rfind("]}").unwrap();
                format!(
                    r#"{},{{"Effect":"Allow","Principal":"*","Action":"kms:Decrypt","Resource":"*"}}]}}"#,
                    &BASE[..end]
                )
            },
        ];
        for v in variants {
            let other = normalize_str(&v).unwrap_or_else(|e| panic!("{e:?} for {v}"));
            assert_ne!(
                canonical(&base).unwrap(),
                canonical(&other).unwrap(),
                "must differ: {v}"
            );
        }
    }

    #[test]
    fn malformed_refused() {
        for bad in [
            "not json",
            "[]",
            r#"{"Version":"2012-10-17"}"#,
            r#"{"Statement":[]}"#,
            r#"{"Statement":[1]}"#,
            r#"{"Statement":[{"Action":[]}]}"#,
            r#"{"Statement":[{"Action":[1]}]}"#,
            r#"{"Statement":[{"Principal":"someone"}]}"#,
            r#"{"Statement":[{"Condition":{"StringEquals":{"k":1.5}}}]}"#,
        ] {
            assert!(
                matches!(normalize_str(bad), Err(PolicyError::Malformed(_))),
                "{bad}"
            );
        }
    }

    const TEMPLATE: &str = r#"{"Version":"2012-10-17","Statement":[
        {"Sid":"Admin","Effect":"Allow","Principal":{"AWS":"arn:aws:iam::{account}:root"},"Action":["kms:DescribeKey","kms:GetKeyPolicy"],"Resource":"*"},
        {"Sid":"BoxOnly","Effect":"Allow","Principal":{"AWS":"{box_role_arn}"},"Action":["kms:Decrypt","kms:GenerateDataKey"],"Resource":"*",
         "Condition":{"StringEqualsIgnoreCase":{"kms:RecipientAttestation:PCR0":"{pcr0s}","kms:EncryptionContext:pb:pcr0":"{pcr0s}"}}}]}"#;

    fn vars() -> Vars {
        Vars::default()
            .one("account", "111")
            .one("box_role_arn", "arn:aws:iam::111:role/pb-box")
            .many("pcr0s", vec!["bb".into(), "aa".into()])
    }

    // Template rendering: single, embedded and list values.
    #[test]
    fn render_matches_deployed_policy() {
        let r = render(TEMPLATE, &vars()).unwrap();
        assert_eq!(
            canonical(&r).unwrap(),
            canonical(&normalize_str(BASE).unwrap()).unwrap()
        );
    }

    #[test]
    fn render_refusals() {
        let missing = Vars::default().one("account", "111");
        assert!(
            matches!(render(TEMPLATE, &missing), Err(PolicyError::Template(m)) if m.starts_with("no value for {"))
        );
        let only_list = Vars::default()
            .one("account", "111")
            .one("box_role_arn", "r");
        assert_eq!(
            render(TEMPLATE, &only_list),
            Err(PolicyError::Template("no value for {pcr0s}".into()))
        );
        let list_inside = Vars::default()
            .many("account", vec!["1".into()])
            .one("box_role_arn", "r")
            .many("pcr0s", vec!["a".into()]);
        assert_eq!(
            render(TEMPLATE, &list_inside),
            Err(PolicyError::Template(
                "list {account} inside a string".into()
            ))
        );
        let braces = vars().one("account", "{pcr0s}");
        assert_eq!(
            render(TEMPLATE, &braces),
            Err(PolicyError::Template("bad value for {account}".into()))
        );
        let empty = vars().many("pcr0s", vec![]);
        assert_eq!(
            render(TEMPLATE, &empty),
            Err(PolicyError::Template("bad value for {pcr0s}".into()))
        );
        assert!(render(r#"{"Statement":[{"Action":"{x"}]}"#, &vars()).is_err());
        assert!(render(r#"{"Statement":[{"{k}":"v"}]}"#, &vars()).is_err());
    }

    // FORMATS §43 item 2: a single value no placeholder uses is refused, naming it.
    #[test]
    fn formats_43_2_render_refuses_an_unused_single_value() {
        assert_eq!(
            render(TEMPLATE, &vars().one("region", "eu-central-1")),
            Err(PolicyError::Unused("no placeholder uses {region}".into()))
        );
        // The same template without its only {account} placeholder: {account} is now unused.
        let lost = TEMPLATE.replace("arn:aws:iam::{account}:root", "arn:aws:iam::111:root");
        assert_eq!(
            render(&lost, &vars()),
            Err(PolicyError::Unused("no placeholder uses {account}".into()))
        );
        render(
            &lost,
            &Vars::default()
                .one("box_role_arn", "r")
                .many("pcr0s", vec!["a".into()]),
        )
        .unwrap();
    }

    // FORMATS §43 item 2: a list value counts as used where its whole-string placeholder appears,
    // and is refused once no placeholder uses it.
    #[test]
    fn formats_43_2_render_refuses_an_unused_list_value() {
        assert_eq!(
            render(TEMPLATE, &vars().many("anchor_arns", vec!["a".into()])),
            Err(PolicyError::Unused(
                "no placeholder uses {anchor_arns}".into()
            ))
        );
        let lost = TEMPLATE.replace(r#""{pcr0s}""#, r#""aa""#);
        assert_eq!(
            render(&lost, &vars()),
            Err(PolicyError::Unused("no placeholder uses {pcr0s}".into()))
        );
        // One remaining occurrence is enough.
        let one_left = TEMPLATE.replacen(r#""{pcr0s}""#, r#""aa""#, 1);
        render(&one_left, &vars()).unwrap();
    }

    // A value with JSON syntax stays a plain string (substitution happens after parsing).
    #[test]
    fn values_cannot_inject_structure() {
        let v = vars().one("box_role_arn", r#"x","Effect":"Allow","Principal":"*"#);
        let r = render(TEMPLATE, &v).unwrap();
        let stmts = r["Statement"].as_array().unwrap();
        assert_eq!(stmts.len(), 2);
        assert!(stmts
            .iter()
            .any(|s| s["Principal"]["AWS"][0] == r#"x","Effect":"Allow","Principal":"*"#));
        assert!(
            stmts.iter().all(|s| s["Principal"] != "*"),
            "no statement gained a wildcard principal"
        );
    }
}

#[cfg(test)]
mod strict_tests {
    use super::*;

    // Duplicate keys at any depth are refused: what the box compares must be what AWS enforces.
    #[test]
    fn duplicate_keys_refused_everywhere() {
        for doc in [
            r#"{"Version":"2012-10-17","Version":"2008-10-17","Statement":[{"Effect":"Deny","Principal":"*","Action":"kms:*","Resource":"*"}]}"#,
            r#"{"Statement":[{"Effect":"Allow","Effect":"Deny","Principal":"*","Action":"kms:Decrypt","Resource":"*"}]}"#,
            r#"{"Statement":[{"Effect":"Allow","Principal":"*","Principal":{"AWS":"arn:aws:iam::1:role/pb-box"},"Action":"kms:Decrypt","Resource":"*"}]}"#,
            r#"{"Statement":[{"Effect":"Allow","Principal":{"AWS":"a","AWS":"b"},"Action":"kms:Decrypt","Resource":"*"}]}"#,
            r#"{"Statement":[{"Effect":"Allow","Principal":"*","Action":"kms:Decrypt","Resource":"*","Condition":{"StringEquals":{"k":"1","k":"2"}}}]}"#,
        ] {
            assert_eq!(
                normalize_str(doc),
                Err(PolicyError::Malformed("duplicate JSON key")),
                "{doc}"
            );
        }
        // Equal keys in different objects are fine.
        normalize_str(r#"{"Statement":[{"Effect":"Allow","Principal":"*","Action":"a","Resource":"*"},{"Effect":"Deny","Principal":"*","Action":"a","Resource":"*"}]}"#).unwrap();
        assert_eq!(
            parse_strict("{} x"),
            Err(PolicyError::Malformed("not JSON")),
            "trailing data"
        );
        assert_eq!(
            parse_strict(r#"{"a":1}"#).unwrap(),
            serde_json::json!({"a":1})
        );
    }
}
