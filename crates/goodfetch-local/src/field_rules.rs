use std::collections::{BTreeMap, HashSet};
use std::sync::OnceLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;

use crate::manifest::{
    CLOUD_MANIFEST_FILE, CloudFieldRule, DatasetDeclaration, ManifestIssue, RuleFormat, TomlVal,
};

/// The JSON Schema dialect accepted for Dataset schemas.
pub const DATASET_SCHEMA_DIALECT: &str = "https://json-schema.org/draft/2020-12/schema";

/// Keywords forbidden in self-contained Dataset schemas.
pub const REFUSED_DATASET_SCHEMA_KEYWORDS: [&str; 6] = [
    "$id",
    "id",
    "$dynamicRef",
    "$dynamicAnchor",
    "$recursiveRef",
    "$recursiveAnchor",
];

const MAX_SCHEMA_DEPTH: usize = 64;
const MOST_SUMMARIZED_FIELDS: usize = 500;

const PRIMITIVE_TYPES: [&str; 7] = [
    "null", "boolean", "object", "array", "number", "string", "integer",
];

const SINGLE_SUBSCHEMA_KEYWORDS: [&str; 11] = [
    "not",
    "if",
    "then",
    "else",
    "items",
    "additionalProperties",
    "unevaluatedProperties",
    "unevaluatedItems",
    "contains",
    "propertyNames",
    "contentSchema",
];

const ARRAY_SUBSCHEMA_KEYWORDS: [&str; 4] = ["allOf", "anyOf", "oneOf", "prefixItems"];

const MAP_SUBSCHEMA_KEYWORDS: [&str; 5] = [
    "properties",
    "patternProperties",
    "dependentSchemas",
    "$defs",
    "definitions",
];

const FINITE_NUMBER_KEYWORDS: [&str; 4] =
    ["minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum"];

const NON_NEGATIVE_INT_KEYWORDS: [&str; 8] = [
    "minLength",
    "maxLength",
    "minItems",
    "maxItems",
    "minProperties",
    "maxProperties",
    "minContains",
    "maxContains",
];

const STRING_KEYWORDS: [&str; 6] = [
    "$comment",
    "title",
    "description",
    "format",
    "contentEncoding",
    "contentMediaType",
];

const BOOLEAN_KEYWORDS: [&str; 4] = ["deprecated", "readOnly", "writeOnly", "uniqueItems"];

/// Validates that `pattern` is a non-empty linear-time regular expression (RE2 / Rust `regex`
/// dialect — zero backreferences, lookaround, atomic groups, conditionals, or possessive
/// quantifiers) and valid under JSON Schema 2020-12 Unicode (`u`) mode.
pub fn validate_re2_pattern(pattern: &str) -> Result<(), String> {
    if pattern.is_empty() {
        return Err("Regular expression cannot be empty.".to_owned());
    }

    let chars: Vec<char> = pattern.chars().collect();
    let mut in_class = false;
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        if ch == '\\' {
            let Some(&next) = chars.get(i + 1) else {
                return Err(
                    "Pattern is not a valid regular expression: trailing escape.".to_owned(),
                );
            };
            if !in_class {
                if ('1'..='9').contains(&next) {
                    return Err(format!(
                        "Numeric backreference \\{next} is not allowed in linear-time (RE2) regular expressions."
                    ));
                }
                if next == 'k' {
                    return Err(
                        "Named backreference \\k is not allowed in linear-time (RE2) regular expressions."
                            .to_owned(),
                    );
                }
                if next == 'g' {
                    return Err(
                        "Backreference \\g is not allowed in linear-time (RE2) regular expressions."
                            .to_owned(),
                    );
                }
            }
            if next.is_ascii_alphabetic()
                && !matches!(
                    next,
                    'b' | 'B'
                        | 'c'
                        | 'd'
                        | 'D'
                        | 'f'
                        | 'n'
                        | 'p'
                        | 'P'
                        | 'r'
                        | 's'
                        | 'S'
                        | 't'
                        | 'u'
                        | 'v'
                        | 'w'
                        | 'W'
                        | 'x'
                )
            {
                return Err(format!(
                    "Invalid Unicode regular expression escape `\\{next}`."
                ));
            }
            i += 2;
            continue;
        }

        if in_class {
            if ch == ']' {
                in_class = false;
            }
            i += 1;
            continue;
        }

        if ch == '[' {
            in_class = true;
            i += 1;
            continue;
        }

        if ch == '(' && chars.get(i + 1) == Some(&'?') {
            let rest: String = chars[i + 2..].iter().take(3).collect();
            if rest.starts_with('=') {
                return Err(
                    "Lookahead (?=...) is not allowed in linear-time (RE2) regular expressions."
                        .to_owned(),
                );
            }
            if rest.starts_with('!') {
                return Err(
                    "Lookahead (?!...) is not allowed in linear-time (RE2) regular expressions."
                        .to_owned(),
                );
            }
            if rest.starts_with("<=") {
                return Err(
                    "Lookbehind (?<=...) is not allowed in linear-time (RE2) regular expressions."
                        .to_owned(),
                );
            }
            if rest.starts_with("<!") {
                return Err(
                    "Lookbehind (?<!...) is not allowed in linear-time (RE2) regular expressions."
                        .to_owned(),
                );
            }
            if rest.starts_with('>') {
                return Err(
                    "Atomic group (?>...) is not allowed in linear-time (RE2) regular expressions."
                        .to_owned(),
                );
            }
            if rest.starts_with('(') {
                return Err(
                    "Conditional (?(...) is not allowed in linear-time (RE2) regular expressions."
                        .to_owned(),
                );
            }
            if rest.starts_with("P=") {
                return Err(
                    "Named backreference (?P=...) is not allowed in linear-time (RE2) regular expressions."
                        .to_owned(),
                );
            }
            i += 2;
            continue;
        }

        if matches!(ch, '*' | '+' | '?') && chars.get(i + 1) == Some(&'+') {
            return Err(format!(
                "Possessive quantifier {ch}+ is not allowed in linear-time (RE2) regular expressions."
            ));
        }

        if ch == '{' {
            let mut j = i + 1;
            let mut has_digit = false;
            while j < chars.len() && chars[j].is_ascii_digit() {
                has_digit = true;
                j += 1;
            }
            if has_digit && j < chars.len() && chars[j] == ',' {
                j += 1;
                while j < chars.len() && chars[j].is_ascii_digit() {
                    j += 1;
                }
            }
            if has_digit && j < chars.len() && chars[j] == '}' {
                if chars.get(j + 1) == Some(&'+') {
                    let quant: String = chars[i..=j].iter().collect();
                    return Err(format!(
                        "Possessive quantifier {quant}+ is not allowed in linear-time (RE2) regular expressions."
                    ));
                }
                i = j + 1;
                continue;
            }
        }

        i += 1;
    }

    Regex::new(pattern)
        .map(|_| ())
        .map_err(|err| format!("Pattern is not a valid regular expression: {err}"))
}

fn is_anchor_name(anchor: &str) -> bool {
    let mut chars = anchor.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

fn encode_pointer_segment(seg: &str) -> String {
    let escaped = seg.replace('~', "~0").replace('/', "~1");
    let mut out = String::with_capacity(escaped.len());
    for byte in escaped.bytes() {
        match byte {
            b'#' => out.push_str("%23"),
            b'%' => out.push_str("%25"),
            b' ' => out.push_str("%20"),
            _ => out.push(char::from(byte)),
        }
    }
    out
}

fn pointer_of(rel_path: &[String]) -> String {
    if rel_path.is_empty() {
        "#".to_owned()
    } else {
        let joined: Vec<String> = rel_path
            .iter()
            .map(|seg| encode_pointer_segment(seg))
            .collect();
        format!("#/{}", joined.join("/"))
    }
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_pointer_segment(seg: &str) -> String {
    let mut bytes = Vec::with_capacity(seg.len());
    let raw = seg.as_bytes();
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'%'
            && i + 2 < raw.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(raw[i + 1]), hex_nibble(raw[i + 2]))
        {
            bytes.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        bytes.push(raw[i]);
        i += 1;
    }
    let decoded = String::from_utf8_lossy(&bytes);
    decoded.replace("~1", "/").replace("~0", "~")
}

fn check_annotation_val(value: &TomlVal, path: &[String], depth: usize, ctx: &mut SchemaWalkCtx) {
    if depth > MAX_SCHEMA_DEPTH {
        ctx.issues.push(ManifestIssue {
            file: CLOUD_MANIFEST_FILE.to_owned(),
            path: path.join("."),
            message: format!("Schema nesting exceeds maximum depth of {MAX_SCHEMA_DEPTH}."),
        });
        return;
    }
    match value {
        TomlVal::Str(_) | TomlVal::Int(_) | TomlVal::Bool(_) => {}
        TomlVal::Float(f) => {
            if !f.is_finite() {
                ctx.issues.push(ManifestIssue {
                    file: CLOUD_MANIFEST_FILE.to_owned(),
                    path: path.join("."),
                    message: "Schema numbers must be finite JSON numbers.".to_owned(),
                });
            }
        }
        TomlVal::Datetime => {
            ctx.issues.push(ManifestIssue {
                file: CLOUD_MANIFEST_FILE.to_owned(),
                path: path.join("."),
                message: "Schema values must be plain JSON values.".to_owned(),
            });
        }
        TomlVal::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                let mut child = path.to_vec();
                child.push(idx.to_string());
                check_annotation_val(item, &child, depth + 1, ctx);
            }
        }
        TomlVal::Table(map) => {
            for (k, v) in map {
                let mut child = path.to_vec();
                child.push(k.clone());
                if REFUSED_DATASET_SCHEMA_KEYWORDS.contains(&k.as_str()) {
                    ctx.issues.push(ManifestIssue {
                        file: CLOUD_MANIFEST_FILE.to_owned(),
                        path: child.join("."),
                        message: format!(
                            "{k} is refused in self-contained Dataset schemas (including annotations)."
                        ),
                    });
                    continue;
                }
                if k == "$ref" {
                    match v.as_str() {
                        Some(reference) if reference.starts_with('#') => {
                            ctx.refs.push(CollectedRef {
                                reference: reference.to_owned(),
                                ref_path: child,
                            });
                        }
                        _ => {
                            ctx.issues.push(ManifestIssue {
                                file: CLOUD_MANIFEST_FILE.to_owned(),
                                path: child.join("."),
                                message:
                                    "External or non-local $ref is refused in Dataset schemas (a schema is never fetched)."
                                        .to_owned(),
                            });
                        }
                    }
                    continue;
                }
                check_annotation_val(v, &child, depth + 1, ctx);
            }
        }
    }
}

fn check_finite_json_val(
    value: &TomlVal,
    path: &[String],
    depth: usize,
    issues: &mut Vec<ManifestIssue>,
) {
    if depth > MAX_SCHEMA_DEPTH {
        issues.push(ManifestIssue {
            file: CLOUD_MANIFEST_FILE.to_owned(),
            path: path.join("."),
            message: format!("Schema nesting exceeds maximum depth of {MAX_SCHEMA_DEPTH}."),
        });
        return;
    }
    match value {
        TomlVal::Str(_) | TomlVal::Int(_) | TomlVal::Bool(_) => {}
        TomlVal::Float(f) => {
            if !f.is_finite() {
                issues.push(ManifestIssue {
                    file: CLOUD_MANIFEST_FILE.to_owned(),
                    path: path.join("."),
                    message: "Schema numbers must be finite JSON numbers.".to_owned(),
                });
            }
        }
        TomlVal::Datetime => {
            issues.push(ManifestIssue {
                file: CLOUD_MANIFEST_FILE.to_owned(),
                path: path.join("."),
                message: "Schema values must be plain JSON values.".to_owned(),
            });
        }
        TomlVal::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                let mut child = path.to_vec();
                child.push(idx.to_string());
                check_finite_json_val(item, &child, depth + 1, issues);
            }
        }
        TomlVal::Table(map) => {
            for (k, v) in map {
                let mut child = path.to_vec();
                child.push(k.clone());
                check_finite_json_val(v, &child, depth + 1, issues);
            }
        }
    }
}

fn check_string_array_schema(
    val: &TomlVal,
    full_path: &[String],
    label: &str,
    issues: &mut Vec<ManifestIssue>,
) -> Vec<String> {
    let Some(items) = val.as_array() else {
        issues.push(ManifestIssue {
            file: CLOUD_MANIFEST_FILE.to_owned(),
            path: full_path.join("."),
            message: format!("{label} must be an array of strings."),
        });
        return Vec::new();
    };
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(items.len());
    let mut has_dup = false;
    for (idx, item) in items.iter().enumerate() {
        match item.as_str() {
            Some(s) => {
                if !seen.insert(s.to_owned()) {
                    has_dup = true;
                }
                out.push(s.to_owned());
            }
            None => {
                let mut entry_path = full_path.to_vec();
                entry_path.push(idx.to_string());
                issues.push(ManifestIssue {
                    file: CLOUD_MANIFEST_FILE.to_owned(),
                    path: entry_path.join("."),
                    message: format!("{label} entries must be strings."),
                });
            }
        }
    }
    if has_dup {
        issues.push(ManifestIssue {
            file: CLOUD_MANIFEST_FILE.to_owned(),
            path: full_path.join("."),
            message: format!("{label} must contain unique field names."),
        });
    }
    out
}

struct CollectedRef {
    reference: String,
    ref_path: Vec<String>,
}

struct SchemaWalkCtx {
    issues: Vec<ManifestIssue>,
    refs: Vec<CollectedRef>,
    validated_pointers: HashSet<String>,
    seen_anchors: HashSet<String>,
}

fn check_dataset_schema_node(
    node: &TomlVal,
    base_path: &[String],
    rel_path: &[String],
    is_root: bool,
    depth: usize,
    ctx: &mut SchemaWalkCtx,
) {
    let mut full = base_path.to_vec();
    full.extend(rel_path.iter().cloned());

    if depth > MAX_SCHEMA_DEPTH {
        ctx.issues.push(ManifestIssue {
            file: CLOUD_MANIFEST_FILE.to_owned(),
            path: full.join("."),
            message: format!("Schema nesting exceeds maximum depth of {MAX_SCHEMA_DEPTH}."),
        });
        return;
    }

    if !is_root && node.as_bool().is_some() {
        ctx.validated_pointers.insert(pointer_of(rel_path));
        return;
    }

    let Some(map) = node.as_table() else {
        ctx.issues.push(ManifestIssue {
            file: CLOUD_MANIFEST_FILE.to_owned(),
            path: full.join("."),
            message: if is_root {
                "A Dataset's schema must be a JSON object.".to_owned()
            } else {
                "A JSON Schema node must be an object or boolean.".to_owned()
            },
        });
        return;
    };

    ctx.validated_pointers.insert(pointer_of(rel_path));

    let push_here = |issues: &mut Vec<ManifestIssue>, key: &str, msg: String| {
        let mut p = full.clone();
        p.push(key.to_owned());
        issues.push(ManifestIssue {
            file: CLOUD_MANIFEST_FILE.to_owned(),
            path: p.join("."),
            message: msg,
        });
    };

    for kw in REFUSED_DATASET_SCHEMA_KEYWORDS {
        if map.contains_key(kw) {
            push_here(
                &mut ctx.issues,
                kw,
                format!("A Dataset's schema holds no {kw}."),
            );
        }
    }

    if map.contains_key("additionalItems") {
        push_here(
            &mut ctx.issues,
            "additionalItems",
            "additionalItems is not valid in JSON Schema 2020-12; use items with prefixItems."
                .to_owned(),
        );
    }

    if map.contains_key("dependencies") {
        push_here(
            &mut ctx.issues,
            "dependencies",
            "dependencies is not valid in JSON Schema 2020-12; use dependentRequired or dependentSchemas."
                .to_owned(),
        );
    }

    if let Some(val) = map.get("$schema") {
        if !is_root {
            push_here(
                &mut ctx.issues,
                "$schema",
                "$schema is allowed only at the root of a Dataset schema.".to_owned(),
            );
        } else if val.as_str() != Some(DATASET_SCHEMA_DIALECT) {
            push_here(
                &mut ctx.issues,
                "$schema",
                format!("Dataset schema $schema must be {DATASET_SCHEMA_DIALECT}."),
            );
        }
    }

    if let Some(val) = map.get("$ref") {
        match val.as_str() {
            Some(reference) if !reference.is_empty() => {
                if !reference.starts_with('#') {
                    push_here(
                        &mut ctx.issues,
                        "$ref",
                        format!(
                            "Its $ref {reference} names no part of this schema: a schema is never fetched."
                        ),
                    );
                } else {
                    let mut ref_path = full.clone();
                    ref_path.push("$ref".to_owned());
                    ctx.refs.push(CollectedRef {
                        reference: reference.to_owned(),
                        ref_path,
                    });
                }
            }
            _ => push_here(
                &mut ctx.issues,
                "$ref",
                "$ref must be a non-empty URI string.".to_owned(),
            ),
        }
    }

    if let Some(val) = map.get("$anchor") {
        match val.as_str() {
            Some(anchor) if is_anchor_name(anchor) => {
                if !ctx.seen_anchors.insert(anchor.to_owned()) {
                    push_here(
                        &mut ctx.issues,
                        "$anchor",
                        format!(
                            "Duplicate $anchor \"{anchor}\": each $anchor must be unique within a Dataset schema."
                        ),
                    );
                } else {
                    ctx.validated_pointers.insert(format!("#{anchor}"));
                }
            }
            _ => push_here(
                &mut ctx.issues,
                "$anchor",
                "$anchor must start with a letter or '_' followed by ASCII letters, digits, '.', '_' or '-'."
                    .to_owned(),
            ),
        }
    }

    if let Some(val) = map.get("$vocabulary") {
        match val.as_table() {
            Some(vocab) => {
                for (uri, flag) in vocab {
                    if flag.as_bool().is_none() {
                        let mut p = full.clone();
                        p.push("$vocabulary".to_owned());
                        p.push(uri.clone());
                        ctx.issues.push(ManifestIssue {
                            file: CLOUD_MANIFEST_FILE.to_owned(),
                            path: p.join("."),
                            message: "$vocabulary entries must be booleans.".to_owned(),
                        });
                    }
                }
            }
            None => push_here(
                &mut ctx.issues,
                "$vocabulary",
                "$vocabulary must be an object mapping vocabulary URIs to booleans.".to_owned(),
            ),
        }
    }

    if let Some(val) = map.get("type") {
        if is_root {
            if val.as_str() != Some("object") {
                push_here(
                    &mut ctx.issues,
                    "type",
                    "A Dataset's root schema type must be \"object\".".to_owned(),
                );
            }
        } else if let Some(ty) = val.as_str() {
            if !PRIMITIVE_TYPES.contains(&ty) {
                push_here(
                    &mut ctx.issues,
                    "type",
                    format!("Invalid JSON Schema type \"{ty}\"."),
                );
            }
        } else if let Some(arr) = val.as_array() {
            if arr.is_empty() {
                push_here(
                    &mut ctx.issues,
                    "type",
                    "type array must name at least one JSON Schema primitive type.".to_owned(),
                );
            } else {
                let mut seen = HashSet::new();
                let valid = arr.iter().all(|entry| {
                    entry
                        .as_str()
                        .is_some_and(|t| PRIMITIVE_TYPES.contains(&t) && seen.insert(t))
                });
                if !valid {
                    push_here(
                        &mut ctx.issues,
                        "type",
                        "type array must contain unique JSON Schema primitive types.".to_owned(),
                    );
                }
            }
        } else {
            push_here(
                &mut ctx.issues,
                "type",
                "type must be a JSON Schema primitive type or array of unique primitive types."
                    .to_owned(),
            );
        }
    }

    if let Some(val) = map.get("required") {
        let mut p = full.clone();
        p.push("required".to_owned());
        let _ = check_string_array_schema(val, &p, "required", &mut ctx.issues);
    }

    if let Some(val) = map.get("dependentRequired") {
        match val.as_table() {
            Some(dep_map) => {
                for (k, v) in dep_map {
                    let mut p = full.clone();
                    p.push("dependentRequired".to_owned());
                    p.push(k.clone());
                    let _ = check_string_array_schema(
                        v,
                        &p,
                        &format!("dependentRequired.{k}"),
                        &mut ctx.issues,
                    );
                }
            }
            None => push_here(
                &mut ctx.issues,
                "dependentRequired",
                "dependentRequired must be an object mapping property names to string arrays."
                    .to_owned(),
            ),
        }
    }

    for arr_kw in ["enum", "examples"] {
        if let Some(val) = map.get(arr_kw) {
            if val.as_array().is_none() {
                push_here(
                    &mut ctx.issues,
                    arr_kw,
                    format!("{arr_kw} must be an array."),
                );
            } else {
                let mut p = full.clone();
                p.push(arr_kw.to_owned());
                check_finite_json_val(val, &p, depth + 1, &mut ctx.issues);
            }
        }
    }

    for kw in FINITE_NUMBER_KEYWORDS {
        if let Some(val) = map.get(kw)
            && val.as_finite_number().is_none()
        {
            push_here(
                &mut ctx.issues,
                kw,
                format!("{kw} must be a finite number."),
            );
        }
    }

    if let Some(val) = map.get("multipleOf")
        && val.as_finite_number().is_none_or(|n| n <= 0.0)
    {
        push_here(
            &mut ctx.issues,
            "multipleOf",
            "multipleOf must be a finite number greater than 0.".to_owned(),
        );
    }

    for kw in NON_NEGATIVE_INT_KEYWORDS {
        if let Some(val) = map.get(kw)
            && val.as_int().is_none_or(|n| n < 0)
        {
            push_here(
                &mut ctx.issues,
                kw,
                format!("{kw} must be a non-negative integer."),
            );
        }
    }

    if let Some(val) = map.get("pattern") {
        match val.as_str() {
            Some(pat) => {
                if let Err(err) = validate_re2_pattern(pat) {
                    push_here(&mut ctx.issues, "pattern", format!("pattern: {err}"));
                }
            }
            None => push_here(
                &mut ctx.issues,
                "pattern",
                "pattern must be a regex string.".to_owned(),
            ),
        }
    }

    for kw in STRING_KEYWORDS {
        if let Some(val) = map.get(kw)
            && val.as_str().is_none()
        {
            push_here(&mut ctx.issues, kw, format!("{kw} must be a string."));
        }
    }

    for kw in BOOLEAN_KEYWORDS {
        if let Some(val) = map.get(kw)
            && val.as_bool().is_none()
        {
            push_here(&mut ctx.issues, kw, format!("{kw} must be a boolean."));
        }
    }

    for kw in SINGLE_SUBSCHEMA_KEYWORDS {
        if let Some(val) = map.get(kw) {
            let mut next_rel = rel_path.to_vec();
            next_rel.push(kw.to_owned());
            check_dataset_schema_node(val, base_path, &next_rel, false, depth + 1, ctx);
        }
    }

    for kw in ARRAY_SUBSCHEMA_KEYWORDS {
        if let Some(val) = map.get(kw) {
            match val.as_array() {
                Some(items) if !items.is_empty() => {
                    for (idx, sub) in items.iter().enumerate() {
                        let mut next_rel = rel_path.to_vec();
                        next_rel.push(kw.to_owned());
                        next_rel.push(idx.to_string());
                        check_dataset_schema_node(sub, base_path, &next_rel, false, depth + 1, ctx);
                    }
                }
                _ => push_here(
                    &mut ctx.issues,
                    kw,
                    format!("{kw} must be a non-empty array of JSON Schemas."),
                ),
            }
        }
    }

    for kw in MAP_SUBSCHEMA_KEYWORDS {
        if let Some(val) = map.get(kw) {
            match val.as_table() {
                Some(sub_map) => {
                    for (sub_key, sub_schema) in sub_map {
                        if kw == "patternProperties"
                            && let Err(err) = validate_re2_pattern(sub_key)
                        {
                            let mut p = full.clone();
                            p.push(kw.to_owned());
                            p.push(sub_key.clone());
                            ctx.issues.push(ManifestIssue {
                                file: CLOUD_MANIFEST_FILE.to_owned(),
                                path: p.join("."),
                                message: format!("patternProperties.{sub_key}: {err}"),
                            });
                        }
                        let mut next_rel = rel_path.to_vec();
                        next_rel.push(kw.to_owned());
                        next_rel.push(sub_key.clone());
                        check_dataset_schema_node(
                            sub_schema,
                            base_path,
                            &next_rel,
                            false,
                            depth + 1,
                            ctx,
                        );
                    }
                }
                None => push_here(
                    &mut ctx.issues,
                    kw,
                    format!("{kw} must be an object mapping names to JSON Schemas."),
                ),
            }
        }
    }

    for (k, v) in map {
        let handled = REFUSED_DATASET_SCHEMA_KEYWORDS.contains(&k.as_str())
            || matches!(
                k.as_str(),
                "additionalItems"
                    | "dependencies"
                    | "$schema"
                    | "$ref"
                    | "$anchor"
                    | "$vocabulary"
                    | "type"
                    | "required"
                    | "dependentRequired"
                    | "enum"
                    | "examples"
                    | "multipleOf"
                    | "pattern"
            )
            || SINGLE_SUBSCHEMA_KEYWORDS.contains(&k.as_str())
            || ARRAY_SUBSCHEMA_KEYWORDS.contains(&k.as_str())
            || MAP_SUBSCHEMA_KEYWORDS.contains(&k.as_str())
            || FINITE_NUMBER_KEYWORDS.contains(&k.as_str())
            || NON_NEGATIVE_INT_KEYWORDS.contains(&k.as_str())
            || STRING_KEYWORDS.contains(&k.as_str())
            || BOOLEAN_KEYWORDS.contains(&k.as_str());
        if !handled {
            let mut p = full.clone();
            p.push(k.clone());
            if matches!(k.as_str(), "const" | "default") {
                check_finite_json_val(v, &p, depth + 1, &mut ctx.issues);
            } else {
                check_annotation_val(v, &p, depth + 1, ctx);
            }
        }
    }
}

/// Validates a Dataset JSON Schema parsed from TOML, returning the set of `required` field names.
pub(crate) fn validate_dataset_schema_toml(
    schema: &TomlVal,
    base_path: &[String],
    issues: &mut Vec<ManifestIssue>,
) -> HashSet<String> {
    let mut ctx = SchemaWalkCtx {
        issues: Vec::new(),
        refs: Vec::new(),
        validated_pointers: HashSet::new(),
        seen_anchors: HashSet::new(),
    };
    check_dataset_schema_node(schema, base_path, &[], true, 0, &mut ctx);

    for collected in &ctx.refs {
        let canonical_target = if collected.reference == "#" {
            "#".to_owned()
        } else if let Some(ptr_body) = collected.reference.strip_prefix("#/") {
            let decoded_segments: Vec<String> =
                ptr_body.split('/').map(decode_pointer_segment).collect();
            pointer_of(&decoded_segments)
        } else {
            collected.reference.clone()
        };

        if !ctx.validated_pointers.contains(&canonical_target) {
            ctx.issues.push(ManifestIssue {
                file: CLOUD_MANIFEST_FILE.to_owned(),
                path: collected.ref_path.join("."),
                message: format!(
                    "Its $ref {} names no part of this schema: a schema is never fetched.",
                    collected.reference
                ),
            });
        }
    }

    // Confirm offline Draft 2020-12 compilation if structural walk passed cleanly.
    if ctx.issues.is_empty()
        && let Ok(json_schema) = schema.to_json()
        && let Err(err) = jsonschema::draft202012::new(&json_schema)
    {
        ctx.issues.push(ManifestIssue {
            file: CLOUD_MANIFEST_FILE.to_owned(),
            path: base_path.join("."),
            message: format!("This schema cannot be compiled: {err}"),
        });
    }

    issues.extend(ctx.issues);

    schema
        .as_table()
        .and_then(|t| t.get("required"))
        .and_then(TomlVal::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(TomlVal::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

/// Errors compiling Dataset JSON Schemas or field rules prior to streaming evaluation.
#[derive(Debug, Error)]
pub enum QualityCompileError {
    #[error("failed to compile JSON Schema for dataset `{dataset}`: {message}")]
    SchemaCompile { dataset: String, message: String },
}

/// Technical-data Verdict values produced by streaming evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QualityVerdict {
    Verified,
    Rejected,
    NeedsReview,
    NotChecked,
}

impl QualityVerdict {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Rejected => "rejected",
            Self::NeedsReview => "needs_review",
            Self::NotChecked => "not_checked",
        }
    }
}

/// Per-field aggregate counts (counts only; never scraped values).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldQualitySummary {
    pub field: String,
    pub null_count: u64,
    pub empty_count: u64,
}

/// Per-rule aggregate pass/fail counts (counts only; never offending values).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "rule", rename_all = "snake_case")]
pub enum FieldRuleQualitySummary {
    Required {
        field: String,
        passed: bool,
        pass_count: u64,
        fail_count: u64,
    },
    Filled {
        field: String,
        passed: bool,
        pass_count: u64,
        fail_count: u64,
    },
    Format {
        field: String,
        passed: bool,
        pass_count: u64,
        fail_count: u64,
    },
    Range {
        field: String,
        passed: bool,
        pass_count: u64,
        fail_count: u64,
    },
    RowCount {
        passed: bool,
        pass_count: u64,
        fail_count: u64,
    },
}

/// Per-Dataset aggregate data-quality summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatasetQualitySummary {
    pub dataset: String,
    pub row_count: u64,
    pub rejected_count: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schema_rejected_count: Option<u64>,
    pub fields: Vec<FieldQualitySummary>,
    pub rules: Vec<FieldRuleQualitySummary>,
}

/// Run-level aggregate data-quality summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataQualitySummary {
    pub verdict: QualityVerdict,
    pub row_count: u64,
    pub rejected_count: u64,
    pub datasets: Vec<DatasetQualitySummary>,
}

struct FieldCounts {
    null_count: u64,
    empty_count: u64,
}

struct RuleCounter {
    spec: CloudFieldRule,
    pass_count: u64,
    fail_count: u64,
}

struct CompiledDatasetState {
    name: String,
    schema: Option<jsonschema::Validator>,
    row_count: u64,
    rejected_count: u64,
    schema_rejected_count: u64,
    fields: BTreeMap<String, FieldCounts>,
    rules: Vec<RuleCounter>,
}

/// Pre-compiled streaming Dataset JSON Schema and `field_rules` evaluator.
///
/// Compiles every Dataset JSON Schema and format matcher ONCE before a run (`0` compiles per
/// emitted row) and evaluates rows in bounded O(fields + rules) memory.
pub struct QualityEvaluator {
    has_checks: bool,
    datasets: BTreeMap<String, CompiledDatasetState>,
}

impl QualityEvaluator {
    /// Compiles Dataset schemas and `field_rules` once before streaming emitted rows.
    pub fn compile(
        datasets: &[DatasetDeclaration],
        primary_dataset: Option<&str>,
        field_rules: &[CloudFieldRule],
    ) -> Result<Self, QualityCompileError> {
        // Ensure format regexes are initialized once before rows arrive.
        let _ = email_regex();
        let _ = iso_date_regex();

        let default_target = primary_dataset
            .map(str::to_owned)
            .or_else(|| {
                if datasets.len() == 1 {
                    Some(datasets[0].name.clone())
                } else {
                    None
                }
            })
            .unwrap_or_else(|| "default".to_owned());

        let mut compiled_map: BTreeMap<String, CompiledDatasetState> = BTreeMap::new();
        let mut has_schema = false;

        for ds in datasets {
            let validator = match &ds.schema {
                Some(schema_json) => {
                    has_schema = true;
                    let built = jsonschema::draft202012::new(schema_json).map_err(|err| {
                        QualityCompileError::SchemaCompile {
                            dataset: ds.name.clone(),
                            message: err.to_string(),
                        }
                    })?;
                    Some(built)
                }
                None => None,
            };
            compiled_map.insert(
                ds.name.clone(),
                CompiledDatasetState {
                    name: ds.name.clone(),
                    schema: validator,
                    row_count: 0,
                    rejected_count: 0,
                    schema_rejected_count: 0,
                    fields: BTreeMap::new(),
                    rules: Vec::new(),
                },
            );
        }

        for rule in field_rules {
            let target_ds = rule
                .dataset()
                .map(str::to_owned)
                .unwrap_or_else(|| default_target.clone());
            let state =
                compiled_map
                    .entry(target_ds.clone())
                    .or_insert_with(|| CompiledDatasetState {
                        name: target_ds,
                        schema: None,
                        row_count: 0,
                        rejected_count: 0,
                        schema_rejected_count: 0,
                        fields: BTreeMap::new(),
                        rules: Vec::new(),
                    });
            if let Some(field) = rule.field()
                && !state.fields.contains_key(field)
                && state.fields.len() < MOST_SUMMARIZED_FIELDS
            {
                state.fields.insert(
                    field.to_owned(),
                    FieldCounts {
                        null_count: 0,
                        empty_count: 0,
                    },
                );
            }
            state.rules.push(RuleCounter {
                spec: rule.clone(),
                pass_count: 0,
                fail_count: 0,
            });
        }

        let has_checks = has_schema || !field_rules.is_empty();
        Ok(Self {
            has_checks,
            datasets: compiled_map,
        })
    }

    /// Whether any Dataset JSON Schema or `field_rules` check is active.
    pub const fn has_checks(&self) -> bool {
        self.has_checks
    }

    /// Whether `name` matches a dataset registered in this evaluator.
    pub fn has_dataset(&self, name: &str) -> bool {
        self.datasets.contains_key(name)
    }

    /// Evaluates one emitted JSON record streaming in memory without buffering the row.
    pub fn observe_row(&mut self, dataset_name: &str, row: &serde_json::Value) {
        if !self.datasets.contains_key(dataset_name) {
            self.datasets.insert(
                dataset_name.to_owned(),
                CompiledDatasetState {
                    name: dataset_name.to_owned(),
                    schema: None,
                    row_count: 0,
                    rejected_count: 0,
                    schema_rejected_count: 0,
                    fields: BTreeMap::new(),
                    rules: Vec::new(),
                },
            );
        }
        let Some(state) = self.datasets.get_mut(dataset_name) else {
            return;
        };

        let prev_rows = state.row_count;
        state.row_count += 1;

        let mut row_rejected = false;
        if let Some(validator) = &state.schema
            && !validator.is_valid(row)
        {
            state.schema_rejected_count += 1;
            row_rejected = true;
        }

        let obj = row.as_object();

        // Update all already-tracked fields in place with zero per-row allocations.
        for (field_name, counts) in &mut state.fields {
            update_field_counts(counts, obj.and_then(|m| m.get(field_name.as_str())));
        }

        // Register newly observed keys (up to `MOST_SUMMARIZED_FIELDS`), counting all prior rows
        // where the field was absent as null.
        if let Some(map) = obj {
            for (key, value) in map {
                if state.fields.contains_key(key.as_str()) {
                    continue;
                }
                if state.fields.len() >= MOST_SUMMARIZED_FIELDS {
                    break;
                }
                let mut counts = FieldCounts {
                    null_count: prev_rows,
                    empty_count: 0,
                };
                update_field_counts(&mut counts, Some(value));
                state.fields.insert(key.clone(), counts);
            }
        }

        for counter in &mut state.rules {
            match &counter.spec {
                CloudFieldRule::Required { field, .. } => {
                    let val = obj.and_then(|m| m.get(field));
                    if is_present_and_non_empty(val) {
                        counter.pass_count += 1;
                    } else {
                        counter.fail_count += 1;
                        row_rejected = true;
                    }
                }
                CloudFieldRule::Filled { field, .. } => {
                    let val = obj.and_then(|m| m.get(field));
                    if is_present_and_non_empty(val) {
                        counter.pass_count += 1;
                    } else {
                        counter.fail_count += 1;
                    }
                }
                CloudFieldRule::Format { field, format, .. } => {
                    let val = obj.and_then(|m| m.get(field));
                    if is_present_and_non_empty(val) {
                        if let Some(v) = val
                            && matches_rule_format(v, *format)
                        {
                            counter.pass_count += 1;
                        } else {
                            counter.fail_count += 1;
                            row_rejected = true;
                        }
                    }
                }
                CloudFieldRule::Range {
                    field, min, max, ..
                } => {
                    let val = obj.and_then(|m| m.get(field));
                    if is_present_and_non_empty(val) {
                        let numeric = val.and_then(parse_finite_number);
                        let in_bounds = numeric.is_some_and(|n| {
                            min.is_none_or(|lo| n >= lo) && max.is_none_or(|hi| n <= hi)
                        });
                        if in_bounds {
                            counter.pass_count += 1;
                        } else {
                            counter.fail_count += 1;
                            row_rejected = true;
                        }
                    }
                }
                CloudFieldRule::RowCount { .. } => {
                    // Evaluated once at `finish()` against final `row_count`.
                }
            }
        }

        if row_rejected {
            state.rejected_count += 1;
        }
    }

    /// Finalizes streaming counters into a Run-level `DataQualitySummary` and Verdict.
    pub fn finish(self) -> DataQualitySummary {
        let mut total_rows = 0u64;
        let mut total_rejected = 0u64;
        let mut any_failed_rule = false;
        let mut any_schema_rejected = false;
        let mut dataset_summaries = Vec::with_capacity(self.datasets.len());

        for (_, ds) in self.datasets {
            total_rows += ds.row_count;
            total_rejected += ds.rejected_count;
            if ds.schema_rejected_count > 0 {
                any_schema_rejected = true;
            }

            let fields: Vec<FieldQualitySummary> = ds
                .fields
                .into_iter()
                .map(|(field, counts)| FieldQualitySummary {
                    field,
                    null_count: counts.null_count,
                    empty_count: counts.empty_count,
                })
                .collect();

            let mut rules = Vec::with_capacity(ds.rules.len());
            for counter in ds.rules {
                let summary = match counter.spec {
                    CloudFieldRule::Required { field, .. } => {
                        let passed = counter.fail_count == 0;
                        if !passed {
                            any_failed_rule = true;
                        }
                        FieldRuleQualitySummary::Required {
                            field,
                            passed,
                            pass_count: counter.pass_count,
                            fail_count: counter.fail_count,
                        }
                    }
                    CloudFieldRule::Filled {
                        field, at_least, ..
                    } => {
                        let passed = if ds.row_count == 0 {
                            true
                        } else {
                            let threshold = u128::from(at_least);
                            let filled_pct_scaled = u128::from(counter.pass_count) * 100;
                            let required_scaled = threshold * u128::from(ds.row_count);
                            counter.pass_count > 0 && filled_pct_scaled >= required_scaled
                        };
                        if !passed {
                            any_failed_rule = true;
                        }
                        FieldRuleQualitySummary::Filled {
                            field,
                            passed,
                            pass_count: counter.pass_count,
                            fail_count: counter.fail_count,
                        }
                    }
                    CloudFieldRule::Format { field, .. } => {
                        let passed = counter.fail_count == 0;
                        if !passed {
                            any_failed_rule = true;
                        }
                        FieldRuleQualitySummary::Format {
                            field,
                            passed,
                            pass_count: counter.pass_count,
                            fail_count: counter.fail_count,
                        }
                    }
                    CloudFieldRule::Range { field, .. } => {
                        let passed = counter.fail_count == 0;
                        if !passed {
                            any_failed_rule = true;
                        }
                        FieldRuleQualitySummary::Range {
                            field,
                            passed,
                            pass_count: counter.pass_count,
                            fail_count: counter.fail_count,
                        }
                    }
                    CloudFieldRule::RowCount { min, max, .. } => {
                        let passed = min.is_none_or(|lo| ds.row_count >= lo)
                            && max.is_none_or(|hi| ds.row_count <= hi);
                        if !passed {
                            any_failed_rule = true;
                        }
                        FieldRuleQualitySummary::RowCount {
                            passed,
                            pass_count: u64::from(passed),
                            fail_count: u64::from(!passed),
                        }
                    }
                };
                rules.push(summary);
            }

            dataset_summaries.push(DatasetQualitySummary {
                dataset: ds.name,
                row_count: ds.row_count,
                rejected_count: ds.rejected_count,
                schema_rejected_count: ds.schema.as_ref().map(|_| ds.schema_rejected_count),
                fields,
                rules,
            });
        }

        let verdict = if !self.has_checks {
            QualityVerdict::NotChecked
        } else if total_rejected > 0 || any_failed_rule || any_schema_rejected {
            QualityVerdict::Rejected
        } else {
            QualityVerdict::Verified
        };

        DataQualitySummary {
            verdict,
            row_count: total_rows,
            rejected_count: total_rejected,
            datasets: dataset_summaries,
        }
    }
}

fn update_field_counts(counts: &mut FieldCounts, val: Option<&serde_json::Value>) {
    match val {
        None | Some(serde_json::Value::Null) => counts.null_count += 1,
        Some(serde_json::Value::String(s)) if s.trim().is_empty() => {
            counts.empty_count += 1;
        }
        Some(serde_json::Value::Array(arr)) if arr.is_empty() => {
            counts.empty_count += 1;
        }
        Some(serde_json::Value::Object(map)) if map.is_empty() => {
            counts.empty_count += 1;
        }
        Some(_) => {}
    }
}

fn is_present_and_non_empty(val: Option<&serde_json::Value>) -> bool {
    match val {
        None | Some(serde_json::Value::Null) => false,
        Some(serde_json::Value::String(s)) => !s.trim().is_empty(),
        Some(serde_json::Value::Array(arr)) => !arr.is_empty(),
        Some(serde_json::Value::Object(map)) => !map.is_empty(),
        Some(serde_json::Value::Bool(_) | serde_json::Value::Number(_)) => true,
    }
}

fn parse_finite_number(val: &serde_json::Value) -> Option<f64> {
    match val {
        serde_json::Value::Number(n) => n.as_f64().filter(|f| f.is_finite()),
        serde_json::Value::String(s) => s.trim().parse::<f64>().ok().filter(|f| f.is_finite()),
        _ => None,
    }
}

fn parse_integer_value(val: &serde_json::Value) -> bool {
    match val {
        serde_json::Value::Number(n) => {
            if n.is_i64() || n.is_u64() {
                true
            } else if let Some(f) = n.as_f64() {
                f.is_finite() && f.fract() == 0.0
            } else {
                false
            }
        }
        serde_json::Value::String(s) => s.trim().parse::<i64>().is_ok(),
        _ => false,
    }
}

fn email_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        // Linear-time RFC-style practical email address check.
        match Regex::new(r"^[^\s@]+@[^\s@]+\.[^\s@]{2,}$") {
            Ok(re) => re,
            Err(_) => unreachable!("static email regex is valid"),
        }
    })
}

fn iso_date_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        match Regex::new(
            r"^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?)?$",
        ) {
            Ok(re) => re,
            Err(_) => unreachable!("static ISO date regex is valid"),
        }
    })
}

fn matches_iso_date(text: &str) -> bool {
    let trimmed = text.trim();
    if !iso_date_regex().is_match(trimmed) {
        return false;
    }
    let (Some(year_s), Some(month_s), Some(day_s)) =
        (trimmed.get(0..4), trimmed.get(5..7), trimmed.get(8..10))
    else {
        return false;
    };
    let (Ok(year), Ok(month), Ok(day)) = (
        year_s.parse::<i32>(),
        month_s.parse::<u8>(),
        day_s.parse::<u8>(),
    ) else {
        return false;
    };
    let Ok(m) = time::Month::try_from(month) else {
        return false;
    };
    time::Date::from_calendar_date(year, m, day).is_ok()
}

fn matches_rule_format(val: &serde_json::Value, format: RuleFormat) -> bool {
    match format {
        RuleFormat::Number => parse_finite_number(val).is_some(),
        RuleFormat::Integer => parse_integer_value(val),
        RuleFormat::Date => val.as_str().is_some_and(matches_iso_date),
        RuleFormat::Url => val.as_str().is_some_and(|s| {
            Url::parse(s.trim())
                .ok()
                .is_some_and(|u| matches!(u.scheme(), "http" | "https") && u.host_str().is_some())
        }),
        RuleFormat::Email => val
            .as_str()
            .is_some_and(|s| email_regex().is_match(s.trim())),
    }
}
