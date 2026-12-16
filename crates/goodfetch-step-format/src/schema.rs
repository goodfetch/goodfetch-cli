use serde_json::{Map, Value, json};

use crate::limits::{
    DEFAULT_MAX_ACTIONS_PER_STEP, DEFAULT_MAX_EXTRACTS_PER_STEP, DEFAULT_MAX_PAGE_CAP,
    DEFAULT_MAX_STEPS, JSON_SCHEMA_DIALECT, LONGEST_DESCRIPTION, LONGEST_LABEL, LONGEST_TEXT,
    MAX_CARRY_FIELDS, MAX_CHOICES, MAX_CLEAN_STEPS, MAX_DATA_API_SIZE, MAX_DOMAINS, MAX_EXAMPLES,
    MAX_FOLLOW_RULES, MAX_FRAMES, MAX_INTERRUPTION_ACTIONS, MAX_KEPT_FILES, MAX_LADDER_RUNGS,
    MAX_LIST_EXAMPLE_ITEMS, MAX_LISTED_ITEMS, MAX_MICRO_EUROS, MAX_PLACE, MAX_RETRIES,
    MAX_RETRY_EVERY_SECONDS, MAX_SAFE_JSON_INT, MAX_SITEMAP_RULES, MAX_URL_PATTERNS,
    MAX_WHEN_SHOWS, MIN_SAFE_JSON_INT, STEP_FORMAT_VERSION,
};

/// Committed canonical JSON Schema (Draft 2020-12) for `steps.json` (`format = "1"`).
pub const EMBEDDED_STEPS_SCHEMA_JSON: &str = include_str!("../schema/steps.schema.json");

fn add_primitive_defs(defs: &mut Map<String, Value>) {
    defs.insert(
        "StableStepId".to_owned(),
        json!({ "type": "string", "pattern": "^st_[0-9a-zA-Z_-]{1,64}$" }),
    );
    defs.insert(
        "StableActionId".to_owned(),
        json!({ "type": "string", "pattern": "^ac_[0-9a-zA-Z_-]{1,64}$" }),
    );
    defs.insert(
        "StableFieldId".to_owned(),
        json!({ "type": "string", "pattern": "^fd_[0-9a-zA-Z_-]{1,64}$" }),
    );
    defs.insert(
        "StableTargetId".to_owned(),
        json!({ "type": "string", "pattern": "^tg_[0-9a-zA-Z_-]{1,64}$" }),
    );
    defs.insert(
        "StepName".to_owned(),
        json!({ "type": "string", "pattern": "^[a-z][a-z0-9_-]*$" }),
    );
    defs.insert(
        "InputName".to_owned(),
        json!({ "type": "string", "maxLength": 64, "pattern": "^[a-z][a-z0-9_]*$" }),
    );
    defs.insert(
        "FieldName".to_owned(),
        json!({ "type": "string", "maxLength": 64, "pattern": "^[a-z][A-Za-z0-9_]*$" }),
    );
    defs.insert(
        "Host".to_owned(),
        json!({
            "type": "string",
            "minLength": 1,
            "maxLength": 253,
            "pattern": "^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$"
        }),
    );
    defs.insert(
        "AllowedDomains".to_owned(),
        json!({
            "type": "array",
            "minItems": 1,
            "maxItems": MAX_DOMAINS,
            "items": { "$ref": "#/$defs/Host" }
        }),
    );
    defs.insert(
        "DataPath".to_owned(),
        json!({
            "type": "string",
            "maxLength": 500,
            "pattern": "^\\$(?:\\.[\\p{L}_@$][\\p{L}\\p{N}_@$-]*|\\[\\d{1,6}\\]|\\[\"[^\"\\\\]{1,200}\"\\])+$"
        }),
    );
    defs.insert(
        "ModelId".to_owned(),
        json!({ "type": "string", "pattern": "^[a-z0-9-]+/[A-Za-z0-9._:-]+$" }),
    );
    defs.insert(
        "PageCap".to_owned(),
        json!({ "type": "integer", "minimum": 1, "maximum": DEFAULT_MAX_PAGE_CAP }),
    );
    defs.insert(
        "UrlPatterns".to_owned(),
        json!({
            "type": "array",
            "maxItems": MAX_URL_PATTERNS,
            "items": { "type": "string", "minLength": 1, "maxLength": 2000 }
        }),
    );
    defs.insert(
        "TargetFingerprint".to_owned(),
        json!({
            "type": "object",
            "properties": {
                "kind": { "type": "string", "minLength": 1, "maxLength": 100 },
                "label": { "anyOf": [{ "type": "string", "maxLength": 500 }, { "type": "null" }] },
                "text": { "anyOf": [{ "type": "string", "maxLength": 2000 }, { "type": "null" }] }
            },
            "required": ["kind", "label", "text"],
            "additionalProperties": false
        }),
    );
}

fn add_target_and_logic_defs(defs: &mut Map<String, Value>) {
    defs.insert(
        "Locator".to_owned(),
        json!({
            "oneOf": [
                {
                    "type": "object",
                    "properties": {
                        "kind": { "type": "string", "const": "role" },
                        "role": { "type": "string", "minLength": 1, "maxLength": 64 },
                        "name": { "type": "string", "maxLength": 2000 }
                    },
                    "required": ["kind", "role", "name"],
                    "additionalProperties": false
                },
                {
                    "type": "object",
                    "properties": {
                        "kind": { "type": "string", "const": "test id" },
                        "value": { "type": "string", "minLength": 1, "maxLength": 2000 }
                    },
                    "required": ["kind", "value"],
                    "additionalProperties": false
                },
                {
                    "type": "object",
                    "properties": {
                        "kind": { "type": "string", "const": "css" },
                        "value": { "type": "string", "minLength": 1, "maxLength": 2000 }
                    },
                    "required": ["kind", "value"],
                    "additionalProperties": false
                },
                {
                    "type": "object",
                    "properties": {
                        "kind": { "type": "string", "const": "xpath" },
                        "value": { "type": "string", "minLength": 1, "maxLength": 2000 }
                    },
                    "required": ["kind", "value"],
                    "additionalProperties": false
                }
            ]
        }),
    );
    defs.insert(
        "ActionItem".to_owned(),
        json!({
            "type": "object",
            "properties": {
                "locator": { "$ref": "#/$defs/Locator" },
                "several": { "type": "string", "enum": ["fail", "first"] }
            },
            "required": ["locator", "several"],
            "additionalProperties": false
        }),
    );
    defs.insert(
        "ActionTarget".to_owned(),
        json!({
            "type": "object",
            "properties": {
                "target_id": { "$ref": "#/$defs/StableTargetId" },
                "fingerprint": { "$ref": "#/$defs/TargetFingerprint" },
                "frames": {
                    "type": "array",
                    "maxItems": MAX_FRAMES,
                    "items": { "$ref": "#/$defs/Locator" }
                },
                "ladder": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": MAX_LADDER_RUNGS,
                    "items": { "$ref": "#/$defs/Locator" }
                },
                "item": { "$ref": "#/$defs/ActionItem" }
            },
            "required": ["target_id", "frames", "ladder"],
            "additionalProperties": false
        }),
    );
    defs.insert(
        "StepCondition".to_owned(),
        json!({
            "oneOf": [
                {
                    "type": "object",
                    "properties": {
                        "is": { "type": "string", "enum": ["there", "visible"] },
                        "target": { "$ref": "#/$defs/ActionTarget" }
                    },
                    "required": ["is", "target"],
                    "additionalProperties": false
                },
                {
                    "type": "object",
                    "properties": {
                        "is": { "type": "string", "const": "text contains" },
                        "target": { "anyOf": [{ "$ref": "#/$defs/ActionTarget" }, { "type": "null" }] },
                        "text": { "type": "string", "minLength": 1, "maxLength": 500 }
                    },
                    "required": ["is", "target", "text"],
                    "additionalProperties": false
                },
                {
                    "type": "object",
                    "properties": {
                        "is": { "type": "string", "const": "url matches" },
                        "matches": { "type": "string", "minLength": 1, "maxLength": 2000 }
                    },
                    "required": ["is", "matches"],
                    "additionalProperties": false
                },
                {
                    "type": "object",
                    "properties": {
                        "is": { "type": "string", "const": "signed in" }
                    },
                    "required": ["is"],
                    "additionalProperties": false
                }
            ]
        }),
    );
    defs.insert(
        "ErrorPolicy".to_owned(),
        json!({
            "type": "object",
            "properties": {
                "retries": { "type": "integer", "minimum": 0, "maximum": MAX_RETRIES },
                "every": { "type": "integer", "minimum": 0, "maximum": MAX_RETRY_EVERY_SECONDS },
                "then": { "type": "string", "enum": ["skip", "stop", "ask a person"] }
            },
            "required": ["retries", "every", "then"],
            "additionalProperties": false
        }),
    );
}

fn input_variant(kind: &str, extra_props: Vec<(&str, Value)>, extra_required: &[&str]) -> Value {
    let mut props = Map::new();
    props.insert("name".to_owned(), json!({ "$ref": "#/$defs/FieldName" }));
    props.insert(
        "label".to_owned(),
        json!({ "type": "string", "minLength": 1, "maxLength": LONGEST_LABEL }),
    );
    props.insert(
        "description".to_owned(),
        json!({ "type": "string", "minLength": 1, "maxLength": LONGEST_DESCRIPTION }),
    );
    props.insert(
        "required".to_owned(),
        json!({ "type": "boolean", "default": false }),
    );
    props.insert(
        "type".to_owned(),
        json!({ "type": "string", "const": kind }),
    );
    for (k, v) in extra_props {
        props.insert(k.to_owned(), v);
    }
    let mut req: Vec<Value> = vec![json!("name"), json!("label"), json!("type")];
    for r in extra_required {
        req.push(json!(r));
    }
    json!({
        "type": "object",
        "properties": props,
        "required": req,
        "additionalProperties": false
    })
}

fn add_input_defs(defs: &mut Map<String, Value>) {
    let list_examples = json!({
        "type": "array",
        "maxItems": MAX_EXAMPLES,
        "items": {
            "type": "array",
            "maxItems": MAX_LIST_EXAMPLE_ITEMS,
            "items": { "type": "string", "maxLength": LONGEST_TEXT }
        }
    });
    let list_default = json!({
        "type": "array",
        "maxItems": MAX_LISTED_ITEMS,
        "items": { "type": "string", "maxLength": LONGEST_TEXT }
    });
    let safe_int = json!({
        "type": "integer",
        "minimum": MIN_SAFE_JSON_INT,
        "maximum": MAX_SAFE_JSON_INT
    });

    defs.insert(
        "StepListInput".to_owned(),
        json!({
            "oneOf": [
                input_variant("text", vec![
                    ("default", json!({ "type": "string", "maxLength": LONGEST_TEXT })),
                    ("examples", json!({ "type": "array", "maxItems": MAX_EXAMPLES, "items": { "type": "string", "maxLength": LONGEST_TEXT } })),
                    ("max_length", json!({ "type": "integer", "exclusiveMinimum": 0, "maximum": LONGEST_TEXT })),
                ], &[]),
                input_variant("url", vec![
                    ("domains", json!({ "$ref": "#/$defs/AllowedDomains" })),
                    ("default", json!({ "type": "string" })),
                    ("examples", json!({ "type": "array", "maxItems": MAX_EXAMPLES, "items": { "type": "string" } })),
                ], &["domains"]),
                input_variant("integer", vec![
                    ("default", safe_int.clone()),
                    ("examples", json!({ "type": "array", "maxItems": MAX_EXAMPLES, "items": safe_int.clone() })),
                    ("minimum", safe_int.clone()),
                    ("maximum", safe_int),
                ], &[]),
                input_variant("number", vec![
                    ("default", json!({ "type": "number" })),
                    ("examples", json!({ "type": "array", "maxItems": MAX_EXAMPLES, "items": { "type": "number" } })),
                    ("minimum", json!({ "type": "number" })),
                    ("maximum", json!({ "type": "number" })),
                ], &[]),
                input_variant("boolean", vec![
                    ("default", json!({ "type": "boolean" })),
                ], &[]),
                input_variant("choice", vec![
                    ("choices", json!({ "type": "array", "minItems": 1, "maxItems": MAX_CHOICES, "items": { "type": "string", "minLength": 1, "maxLength": 100 } })),
                    ("default", json!({ "type": "string" })),
                    ("examples", json!({ "type": "array", "maxItems": MAX_EXAMPLES, "items": { "type": "string" } })),
                ], &["choices"]),
                input_variant("list", vec![
                    ("domains", json!({ "$ref": "#/$defs/AllowedDomains" })),
                    ("default", list_default.clone()),
                    ("examples", list_examples.clone()),
                ], &[]),
                input_variant("secret", vec![
                    ("domains", json!({ "$ref": "#/$defs/AllowedDomains" })),
                ], &["domains"]),
                input_variant("secret_value", vec![
                    ("max_length", json!({ "type": "integer", "exclusiveMinimum": 0, "maximum": LONGEST_TEXT })),
                ], &[]),
            ]
        }),
    );

    defs.insert(
        "UrlListInput".to_owned(),
        input_variant(
            "list",
            vec![
                ("domains", json!({ "$ref": "#/$defs/AllowedDomains" })),
                ("default", list_default),
                ("examples", list_examples.clone()),
            ],
            &["domains"],
        ),
    );

    defs.insert(
        "ForEachInput".to_owned(),
        json!({
            "type": "object",
            "properties": {
                "input": input_variant(
                    "list",
                    vec![
                        ("domains", json!({ "$ref": "#/$defs/AllowedDomains" })),
                        ("default", json!({
                            "type": "array",
                            "minItems": 1,
                            "maxItems": MAX_LISTED_ITEMS,
                            "items": { "type": "string", "maxLength": LONGEST_TEXT }
                        })),
                        ("examples", list_examples),
                    ],
                    &["default"],
                )
            },
            "required": ["input"],
            "additionalProperties": false
        }),
    );
}

fn action_variant(kind: &str, extra_props: Vec<(&str, Value)>, extra_required: &[&str]) -> Value {
    let mut props = Map::new();
    props.insert("id".to_owned(), json!({ "$ref": "#/$defs/StableActionId" }));
    props.insert(
        "kind".to_owned(),
        json!({ "type": "string", "const": kind }),
    );
    for (k, v) in extra_props {
        props.insert(k.to_owned(), v);
    }
    props.insert(
        "only_if".to_owned(),
        json!({ "$ref": "#/$defs/StepCondition" }),
    );
    props.insert(
        "on_error".to_owned(),
        json!({ "$ref": "#/$defs/ErrorPolicy" }),
    );
    props.insert(
        "effect".to_owned(),
        json!({ "type": "boolean", "const": true }),
    );

    let mut req: Vec<Value> = vec![json!("id"), json!("kind")];
    for r in extra_required {
        req.push(json!(r));
    }
    json!({
        "type": "object",
        "properties": props,
        "required": req,
        "additionalProperties": false
    })
}

fn add_action_defs(defs: &mut Map<String, Value>) {
    let target_ref = json!({ "$ref": "#/$defs/ActionTarget" });
    let input_ref = json!({ "$ref": "#/$defs/StepListInput" });
    let addr = json!({ "type": "string", "minLength": 1, "maxLength": 2000 });

    defs.insert(
        "PageAction".to_owned(),
        json!({
            "oneOf": [
                action_variant("go", vec![("url", addr.clone()), ("input", input_ref.clone())], &["url"]),
                action_variant("switch tab", vec![("to", json!({ "type": "string", "enum": ["newest", "first"] }))], &["to"]),
                action_variant("click", vec![("target", target_ref.clone())], &["target"]),
                action_variant("fill", vec![("target", target_ref.clone()), ("value", json!({ "type": "string", "maxLength": 2000 })), ("input", input_ref.clone())], &["target", "value"]),
                action_variant("choose", vec![("target", target_ref.clone()), ("option", addr.clone()), ("input", input_ref.clone())], &["target", "option"]),
                action_variant("hover", vec![("target", target_ref.clone())], &["target"]),
                action_variant("press", vec![("key", json!({ "type": "string", "minLength": 1, "maxLength": 50 })), ("target", json!({ "anyOf": [target_ref.clone(), { "type": "null" }] }))], &["key", "target"]),
                action_variant("check", vec![("target", target_ref.clone()), ("checked", json!({ "type": "boolean" }))], &["target", "checked"]),
                action_variant("upload", vec![("target", target_ref.clone()), ("file", json!({ "type": "string", "minLength": 1, "maxLength": 200 }))], &["target", "file"]),
                action_variant("download", vec![("target", target_ref.clone()), ("name", json!({ "type": "string", "minLength": 1, "maxLength": 200 }))], &["target", "name"]),
                action_variant("dialog", vec![("answer", json!({ "type": "string", "enum": ["accept", "dismiss"] })), ("text", json!({ "anyOf": [{ "type": "string", "maxLength": 2000 }, { "type": "null" }] })), ("input", input_ref)], &["answer", "text"]),
                action_variant("wait for element", vec![("target", target_ref.clone()), ("state", json!({ "type": "string", "enum": ["visible", "hidden", "enabled"] }))], &["target", "state"]),
                action_variant("wait for url", vec![("matches", addr.clone())], &["matches"]),
                action_variant("wait for response", vec![("matches", addr)], &["matches"]),
                action_variant("expect", vec![("target", target_ref), ("contains", json!({ "anyOf": [{ "type": "string", "maxLength": 2000 }, { "type": "null" }] }))], &["target", "contains"]),
                action_variant("ask", vec![("question", json!({ "type": "string", "minLength": 1, "maxLength": 500 }))], &["question"]),
            ]
        }),
    );

    defs.insert(
        "InterruptionRule".to_owned(),
        json!({
            "type": "object",
            "properties": {
                "shows": { "$ref": "#/$defs/ActionTarget" },
                "do": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": MAX_INTERRUPTION_ACTIONS,
                    "items": { "$ref": "#/$defs/PageAction" }
                }
            },
            "required": ["shows", "do"],
            "additionalProperties": false
        }),
    );

    defs.insert(
        "SignInStep".to_owned(),
        json!({
            "type": "object",
            "properties": {
                "page": { "type": "string", "minLength": 1, "maxLength": 2000, "pattern": "^https?://" },
                "check": {
                    "anyOf": [
                        {
                            "type": "object",
                            "properties": {
                                "target": { "$ref": "#/$defs/ActionTarget" },
                                "contains": { "anyOf": [{ "type": "string", "minLength": 1, "maxLength": 2000 }, { "type": "null" }] }
                            },
                            "required": ["target", "contains"],
                            "additionalProperties": false
                        },
                        { "type": "null" }
                    ]
                },
                "keep": { "anyOf": [{ "$ref": "#/$defs/InputName" }, { "type": "null" }] },
                "codes": {
                    "oneOf": [
                        {
                            "type": "object",
                            "properties": { "to": { "type": "string", "const": "a person" } },
                            "required": ["to"],
                            "additionalProperties": false
                        },
                        {
                            "type": "object",
                            "properties": {
                                "to": { "type": "string", "const": "a code source" },
                                "source": { "type": "string", "minLength": 1, "maxLength": 100 }
                            },
                            "required": ["to", "source"],
                            "additionalProperties": false
                        }
                    ]
                }
            },
            "required": ["page", "check", "keep", "codes"],
            "additionalProperties": false
        }),
    );

    defs.insert(
        "KeptFile".to_owned(),
        json!({
            "oneOf": [
                {
                    "type": "object",
                    "properties": {
                        "keep": { "type": "string", "const": "screenshot" },
                        "name": { "type": "string", "minLength": 1, "maxLength": 64, "pattern": "^[a-z][a-z0-9_-]*$" },
                        "of": { "anyOf": [{ "$ref": "#/$defs/ActionTarget" }, { "type": "null" }] }
                    },
                    "required": ["keep", "name", "of"],
                    "additionalProperties": false
                },
                {
                    "type": "object",
                    "properties": {
                        "keep": { "type": "string", "const": "pdf" },
                        "name": { "type": "string", "minLength": 1, "maxLength": 64, "pattern": "^[a-z][a-z0-9_-]*$" }
                    },
                    "required": ["keep", "name"],
                    "additionalProperties": false
                },
                {
                    "type": "object",
                    "properties": {
                        "keep": { "type": "string", "const": "download" },
                        "name": { "type": "string", "minLength": 1, "maxLength": 2000 }
                    },
                    "required": ["keep", "name"],
                    "additionalProperties": false
                }
            ]
        }),
    );
}

fn add_crawl_and_field_defs(defs: &mut Map<String, Value>) {
    defs.insert(
        "FollowRule".to_owned(),
        json!({
            "type": "object",
            "properties": {
                "links": { "type": "string", "minLength": 1, "maxLength": 2000 },
                "label": { "$ref": "#/$defs/StepName" },
                "include": { "$ref": "#/$defs/UrlPatterns" },
                "exclude": { "$ref": "#/$defs/UrlPatterns" },
                "limit": { "type": "integer", "minimum": 1 },
                "carry": {
                    "type": "array",
                    "maxItems": MAX_CARRY_FIELDS,
                    "uniqueItems": true,
                    "items": { "type": "string", "minLength": 1, "maxLength": 64 }
                }
            },
            "required": ["links", "label"],
            "additionalProperties": false
        }),
    );

    defs.insert(
        "Pagination".to_owned(),
        json!({
            "oneOf": [
                {
                    "type": "object",
                    "properties": {
                        "by": { "type": "string", "enum": ["next link", "page numbers"] },
                        "links": { "type": "string", "minLength": 1, "maxLength": 2000 },
                        "cap": { "$ref": "#/$defs/PageCap" }
                    },
                    "required": ["by", "links", "cap"],
                    "additionalProperties": false
                },
                {
                    "type": "object",
                    "properties": {
                        "by": { "type": "string", "const": "load more" },
                        "button": { "type": "string", "minLength": 1, "maxLength": 2000 },
                        "cap": { "$ref": "#/$defs/PageCap" }
                    },
                    "required": ["by", "button", "cap"],
                    "additionalProperties": false
                },
                {
                    "type": "object",
                    "properties": {
                        "by": { "type": "string", "const": "infinite scroll" },
                        "cap": { "$ref": "#/$defs/PageCap" }
                    },
                    "required": ["by", "cap"],
                    "additionalProperties": false
                },
                {
                    "type": "object",
                    "properties": {
                        "by": { "type": "string", "const": "data API" },
                        "way": { "type": "string", "const": "page" },
                        "url": { "type": "string", "minLength": 1, "maxLength": 2000, "pattern": "^https?://.*\\{page\\}" },
                        "items": { "$ref": "#/$defs/DataPath" },
                        "cap": { "$ref": "#/$defs/PageCap" }
                    },
                    "required": ["by", "way", "url", "items", "cap"],
                    "additionalProperties": false
                },
                {
                    "type": "object",
                    "properties": {
                        "by": { "type": "string", "const": "data API" },
                        "way": { "type": "string", "const": "offset" },
                        "url": { "type": "string", "minLength": 1, "maxLength": 2000, "pattern": "^https?://.*\\{offset\\}" },
                        "size": { "type": "integer", "minimum": 1, "maximum": MAX_DATA_API_SIZE },
                        "items": { "$ref": "#/$defs/DataPath" },
                        "cap": { "$ref": "#/$defs/PageCap" }
                    },
                    "required": ["by", "way", "url", "size", "items", "cap"],
                    "additionalProperties": false
                },
                {
                    "type": "object",
                    "properties": {
                        "by": { "type": "string", "const": "data API" },
                        "way": { "type": "string", "const": "cursor" },
                        "url": { "type": "string", "minLength": 1, "maxLength": 2000, "pattern": "^https?://.*\\{cursor\\}" },
                        "cursor": { "$ref": "#/$defs/DataPath" },
                        "items": { "$ref": "#/$defs/DataPath" },
                        "cap": { "$ref": "#/$defs/PageCap" }
                    },
                    "required": ["by", "way", "url", "cursor", "items", "cap"],
                    "additionalProperties": false
                },
                {
                    "type": "object",
                    "properties": {
                        "by": { "type": "string", "const": "data API" },
                        "way": { "type": "string", "const": "next address" },
                        "url": { "type": "string", "minLength": 1, "maxLength": 2000, "pattern": "^https?://.*" },
                        "next": { "$ref": "#/$defs/DataPath" },
                        "items": { "$ref": "#/$defs/DataPath" },
                        "cap": { "$ref": "#/$defs/PageCap" }
                    },
                    "required": ["by", "way", "url", "next", "items", "cap"],
                    "additionalProperties": false
                }
            ]
        }),
    );

    defs.insert(
        "FieldRead".to_owned(),
        json!({
            "oneOf": [
                { "type": "object", "properties": { "kind": { "type": "string", "const": "text" } }, "required": ["kind"], "additionalProperties": false },
                { "type": "object", "properties": { "kind": { "type": "string", "const": "link" } }, "required": ["kind"], "additionalProperties": false },
                { "type": "object", "properties": { "kind": { "type": "string", "const": "image" } }, "required": ["kind"], "additionalProperties": false },
                { "type": "object", "properties": { "kind": { "type": "string", "const": "html" } }, "required": ["kind"], "additionalProperties": false },
                { "type": "object", "properties": { "kind": { "type": "string", "const": "attribute" }, "name": { "type": "string", "minLength": 1, "maxLength": 200 } }, "required": ["kind", "name"], "additionalProperties": false }
            ]
        }),
    );

    defs.insert(
        "CleanStep".to_owned(),
        json!({
            "oneOf": [
                { "type": "object", "properties": { "kind": { "type": "string", "const": "trim" } }, "required": ["kind"], "additionalProperties": false },
                { "type": "object", "properties": { "kind": { "type": "string", "const": "collapse spaces" } }, "required": ["kind"], "additionalProperties": false },
                { "type": "object", "properties": { "kind": { "type": "string", "const": "replace" }, "find": { "type": "string", "minLength": 1, "maxLength": 2000 }, "with": { "type": "string", "maxLength": 2000 } }, "required": ["kind", "find", "with"], "additionalProperties": false },
                { "type": "object", "properties": { "kind": { "type": "string", "const": "keep match" }, "pattern": { "type": "string", "minLength": 1, "maxLength": 2000 } }, "required": ["kind", "pattern"], "additionalProperties": false },
                { "type": "object", "properties": { "kind": { "type": "string", "const": "number" }, "decimal": { "type": "string", "enum": [".", ","] } }, "required": ["kind", "decimal"], "additionalProperties": false },
                { "type": "object", "properties": { "kind": { "type": "string", "const": "date" }, "order": { "type": "string", "enum": ["day first", "month first", "year first"] } }, "required": ["kind", "order"], "additionalProperties": false }
            ]
        }),
    );

    defs.insert(
        "FieldType".to_owned(),
        json!({ "type": "string", "enum": ["text", "number", "integer", "date", "url"] }),
    );

    defs.insert(
        "FieldTake".to_owned(),
        json!({
            "oneOf": [
                { "type": "object", "properties": { "kind": { "type": "string", "const": "all" } }, "required": ["kind"], "additionalProperties": false },
                { "type": "object", "properties": { "kind": { "type": "string", "const": "first" }, "n": { "type": "integer", "minimum": 1, "maximum": MAX_PLACE }, "per": { "type": "string", "enum": ["page", "total"] } }, "required": ["kind", "n", "per"], "additionalProperties": false },
                { "type": "object", "properties": { "kind": { "type": "string", "const": "nth" }, "n": { "type": "integer", "minimum": 1, "maximum": MAX_PLACE } }, "required": ["kind", "n"], "additionalProperties": false },
                { "type": "object", "properties": { "kind": { "type": "string", "const": "range" }, "from": { "type": "integer", "minimum": 1, "maximum": MAX_PLACE }, "to": { "type": "integer", "minimum": 1, "maximum": MAX_PLACE } }, "required": ["kind", "from", "to"], "additionalProperties": false },
                { "type": "object", "properties": { "kind": { "type": "string", "const": "filter" }, "contains": { "type": "string", "minLength": 1, "maxLength": 200 } }, "required": ["kind", "contains"], "additionalProperties": false }
            ]
        }),
    );

    defs.insert(
        "FieldItem".to_owned(),
        json!({
            "type": "object",
            "properties": {
                "locator": { "$ref": "#/$defs/Locator" },
                "several": { "type": "string", "enum": ["fail", "first", "list"] }
            },
            "required": ["locator", "several"],
            "additionalProperties": false
        }),
    );

    defs.insert(
        "DataSource".to_owned(),
        json!({
            "oneOf": [
                { "type": "object", "properties": { "kind": { "type": "string", "const": "metadata" } }, "required": ["kind"], "additionalProperties": false },
                { "type": "object", "properties": { "kind": { "type": "string", "const": "json-ld" } }, "required": ["kind"], "additionalProperties": false },
                { "type": "object", "properties": { "kind": { "type": "string", "const": "script" }, "id": { "type": "string", "minLength": 1, "maxLength": 200 } }, "required": ["kind", "id"], "additionalProperties": false },
                { "type": "object", "properties": { "kind": { "type": "string", "const": "response" }, "url": { "type": "string", "format": "uri", "maxLength": 2000 } }, "required": ["kind", "url"], "additionalProperties": false }
            ]
        }),
    );

    defs.insert(
        "ElementField".to_owned(),
        json!({
            "type": "object",
            "properties": {
                "id": { "$ref": "#/$defs/StableFieldId" },
                "target_id": { "$ref": "#/$defs/StableTargetId" },
                "fingerprint": { "$ref": "#/$defs/TargetFingerprint" },
                "frames": { "type": "array", "maxItems": MAX_FRAMES, "items": { "$ref": "#/$defs/Locator" } },
                "ladder": { "type": "array", "minItems": 1, "maxItems": MAX_LADDER_RUNGS, "items": { "$ref": "#/$defs/Locator" } },
                "item": { "$ref": "#/$defs/FieldItem" },
                "take": { "$ref": "#/$defs/FieldTake" },
                "read": { "$ref": "#/$defs/FieldRead" },
                "type": { "$ref": "#/$defs/FieldType" },
                "required": { "type": "boolean" },
                "clean": { "type": "array", "maxItems": MAX_CLEAN_STEPS, "items": { "$ref": "#/$defs/CleanStep" } },
                "identifies": { "type": "boolean" }
            },
            "required": ["id", "target_id", "frames", "ladder", "read", "type", "required", "clean", "identifies"],
            "additionalProperties": false
        }),
    );

    defs.insert(
        "ContextField".to_owned(),
        json!({
            "oneOf": [
                {
                    "type": "object",
                    "properties": {
                        "id": { "$ref": "#/$defs/StableFieldId" },
                        "context": { "type": "string", "const": "url" },
                        "type": { "$ref": "#/$defs/FieldType" },
                        "required": { "type": "boolean" },
                        "clean": { "type": "array", "maxItems": MAX_CLEAN_STEPS, "items": { "$ref": "#/$defs/CleanStep" } },
                        "identifies": { "type": "boolean" }
                    },
                    "required": ["id", "context", "type", "required", "clean", "identifies"],
                    "additionalProperties": false
                },
                {
                    "type": "object",
                    "properties": {
                        "id": { "$ref": "#/$defs/StableFieldId" },
                        "context": { "type": "string", "const": "data" },
                        "source": { "$ref": "#/$defs/DataSource" },
                        "path": { "$ref": "#/$defs/DataPath" },
                        "type": { "$ref": "#/$defs/FieldType" },
                        "required": { "type": "boolean" },
                        "clean": { "type": "array", "maxItems": MAX_CLEAN_STEPS, "items": { "$ref": "#/$defs/CleanStep" } },
                        "identifies": { "type": "boolean" }
                    },
                    "required": ["id", "context", "source", "path", "type", "required", "clean", "identifies"],
                    "additionalProperties": false
                },
                {
                    "type": "object",
                    "properties": {
                        "id": { "$ref": "#/$defs/StableFieldId" },
                        "context": { "type": "string", "const": "model" },
                        "instruction": { "type": "string", "minLength": 1, "maxLength": 2000 },
                        "model": { "$ref": "#/$defs/ModelId" },
                        "per_run": { "anyOf": [{ "type": "integer", "minimum": 0, "maximum": MAX_MICRO_EUROS }, { "type": "null" }] },
                        "type": { "$ref": "#/$defs/FieldType" },
                        "required": { "type": "boolean" },
                        "clean": { "type": "array", "maxItems": MAX_CLEAN_STEPS, "items": { "$ref": "#/$defs/CleanStep" } },
                        "identifies": { "type": "boolean" }
                    },
                    "required": ["id", "context", "instruction", "model", "per_run", "type", "required", "clean", "identifies"],
                    "additionalProperties": false
                }
            ]
        }),
    );

    defs.insert(
        "DeclaredField".to_owned(),
        json!({
            "oneOf": [
                { "$ref": "#/$defs/ElementField" },
                { "$ref": "#/$defs/ContextField" }
            ]
        }),
    );

    defs.insert(
        "Extract".to_owned(),
        json!({
            "type": "object",
            "properties": {
                "dataset": { "$ref": "#/$defs/StepName" },
                "instruction": { "type": "string" },
                "fields": {
                    "type": "object",
                    "propertyNames": { "type": "string", "minLength": 1, "maxLength": 200 },
                    "additionalProperties": { "$ref": "#/$defs/DeclaredField" }
                }
            },
            "required": ["dataset"],
            "additionalProperties": false
        }),
    );
}

fn add_seed_and_step_defs(defs: &mut Map<String, Value>) {
    defs.insert(
        "Seed".to_owned(),
        json!({
            "oneOf": [
                {
                    "type": "object",
                    "properties": {
                        "url": { "type": "string", "pattern": "^https?://" },
                        "label": { "$ref": "#/$defs/StepName" },
                        "payload": {}
                    },
                    "required": ["url", "label"],
                    "additionalProperties": false
                },
                {
                    "type": "object",
                    "properties": {
                        "input": { "$ref": "#/$defs/UrlListInput" },
                        "label": { "$ref": "#/$defs/StepName" }
                    },
                    "required": ["input", "label"],
                    "additionalProperties": false
                },
                {
                    "type": "object",
                    "properties": {
                        "sitemap": { "type": "string", "maxLength": 2000, "pattern": "^https?://" },
                        "rules": {
                            "type": "array",
                            "minItems": 1,
                            "maxItems": MAX_SITEMAP_RULES,
                            "items": {
                                "type": "object",
                                "properties": {
                                    "pattern": { "type": "string", "minLength": 1, "maxLength": 2000 },
                                    "label": { "$ref": "#/$defs/StepName" }
                                },
                                "required": ["pattern", "label"],
                                "additionalProperties": false
                            }
                        }
                    },
                    "required": ["sitemap", "rules"],
                    "additionalProperties": false
                }
            ]
        }),
    );

    defs.insert(
        "Step".to_owned(),
        json!({
            "type": "object",
            "properties": {
                "id": { "$ref": "#/$defs/StableStepId" },
                "name": { "$ref": "#/$defs/StepName" },
                "payload_schema": {
                    "type": "object",
                    "additionalProperties": {}
                },
                "settings": {
                    "type": "object",
                    "properties": {
                        "fetch.tier": {
                            "type": "string",
                            "enum": ["auto", "http", "discovered_api", "browser_fetch", "light_browser", "browser"]
                        }
                    },
                    "additionalProperties": false
                },
                "do": {
                    "type": "array",
                    "maxItems": DEFAULT_MAX_ACTIONS_PER_STEP,
                    "items": { "$ref": "#/$defs/PageAction" }
                },
                "only_if": { "$ref": "#/$defs/StepCondition" },
                "on_error": { "$ref": "#/$defs/ErrorPolicy" },
                "when_shows": {
                    "type": "array",
                    "maxItems": MAX_WHEN_SHOWS,
                    "items": { "$ref": "#/$defs/InterruptionRule" }
                },
                "sign_in": { "$ref": "#/$defs/SignInStep" },
                "files": {
                    "type": "array",
                    "maxItems": MAX_KEPT_FILES,
                    "items": { "$ref": "#/$defs/KeptFile" }
                },
                "follow": {
                    "type": "array",
                    "maxItems": MAX_FOLLOW_RULES,
                    "items": { "$ref": "#/$defs/FollowRule" }
                },
                "paginate": { "$ref": "#/$defs/Pagination" },
                "extract": {
                    "type": "array",
                    "maxItems": DEFAULT_MAX_EXTRACTS_PER_STEP,
                    "items": { "$ref": "#/$defs/Extract" }
                }
            },
            "required": ["id", "name"],
            "additionalProperties": false
        }),
    );
}

/// Emits the canonical JSON Schema Draft 2020-12 document for `steps.json` (`format = "1"`).
pub fn steps_json_schema() -> Value {
    let mut defs = Map::new();
    add_primitive_defs(&mut defs);
    add_target_and_logic_defs(&mut defs);
    add_input_defs(&mut defs);
    add_action_defs(&mut defs);
    add_crawl_and_field_defs(&mut defs);
    add_seed_and_step_defs(&mut defs);

    json!({
        "$schema": JSON_SCHEMA_DIALECT,
        "$id": "https://goodfetch.dev/schemas/steps.schema.json",
        "title": "Goodfetch Step-List Recipe (steps.json)",
        "description": "Canonical step-list Recipe AST schema (format = \"1\") owned by goodfetch-step-format.",
        "type": "object",
        "properties": {
            "format": {
                "type": "string",
                "const": STEP_FORMAT_VERSION
            },
            "steps": {
                "type": "array",
                "maxItems": DEFAULT_MAX_STEPS,
                "items": { "$ref": "#/$defs/Step" }
            },
            "seeds": {
                "type": "array",
                "minItems": 1,
                "items": { "$ref": "#/$defs/Seed" }
            },
            "for_each": {
                "anyOf": [
                    { "$ref": "#/$defs/ForEachInput" },
                    { "type": "null" }
                ]
            }
        },
        "required": ["format", "steps"],
        "additionalProperties": false,
        "$defs": defs
    })
}

/// Emits `steps_json_schema()` formatted with deterministic 2-space pretty JSON and a trailing
/// newline (matching `crates/goodfetch-step-format/schema/steps.schema.json`).
pub fn steps_json_schema_pretty() -> String {
    let mut rendered =
        serde_json::to_string_pretty(&steps_json_schema()).unwrap_or_else(|_| "{}".to_owned());
    rendered.push('\n');
    rendered
}
