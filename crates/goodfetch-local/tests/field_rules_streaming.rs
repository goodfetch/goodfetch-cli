use goodfetch_local::field_rules::{
    FieldRuleQualitySummary, QualityEvaluator, QualityVerdict, validate_re2_pattern,
};
use goodfetch_local::manifest::{CloudFieldRule, DatasetDeclaration, RuleFormat};
use serde_json::json;

#[test]
fn re2_validator_accepts_linear_patterns_and_refuses_backtracking_or_invalid_unicode_escapes() {
    for ok in [
        r"^[A-Z0-9-]+$",
        r"^\d{4}-\d{2}-\d{2}$",
        r"https?://example\.com/[a-z0-9/_-]+",
        r"[\p{L}\p{N}_-]+",
    ] {
        assert!(
            validate_re2_pattern(ok).is_ok(),
            "expected valid RE2 pattern `{ok}`"
        );
    }

    for bad in [
        "",
        r"(a)\1",
        r"(?<x>a)\k<x>",
        r"(?P<x>a)(?P=x)",
        r"(a)\g<1>",
        r"(?=foo)bar",
        r"(?!foo)bar",
        r"(?<=foo)bar",
        r"(?<!foo)bar",
        r"(?>a+)b",
        r"(?(1)a|b)",
        r"a*+",
        r"a++",
        r"a?+",
        r"a{1,3}+",
        r"\a",
        r"[unclosed",
    ] {
        assert!(
            validate_re2_pattern(bad).is_err(),
            "expected invalid RE2 pattern `{bad}` to be refused"
        );
    }
}

#[test]
fn streaming_evaluator_produces_verified_and_rejected_verdicts_without_retaining_values() {
    let schema = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "required": ["sku", "price"],
        "additionalProperties": false,
        "properties": {
            "sku": { "type": "string", "pattern": "^[A-Z0-9-]+$" },
            "price": { "$ref": "#/$defs/money" },
            "stock": { "type": "integer", "minimum": 0 },
            "updated_at": { "type": "string" },
            "url": { "type": ["string", "null"] },
            "seller_email": { "type": "string" }
        },
        "$defs": {
            "money": { "type": "number", "minimum": 0 }
        }
    });

    let datasets = vec![DatasetDeclaration {
        name: "products".to_owned(),
        schema: Some(schema),
        key: vec!["sku".to_owned()],
    }];

    let rules = vec![
        CloudFieldRule::Required {
            dataset: Some("products".to_owned()),
            field: "sku".to_owned(),
        },
        CloudFieldRule::Filled {
            dataset: Some("products".to_owned()),
            field: "url".to_owned(),
            at_least: 75,
        },
        CloudFieldRule::Format {
            dataset: Some("products".to_owned()),
            field: "price".to_owned(),
            format: RuleFormat::Number,
        },
        CloudFieldRule::Format {
            dataset: Some("products".to_owned()),
            field: "stock".to_owned(),
            format: RuleFormat::Integer,
        },
        CloudFieldRule::Format {
            dataset: Some("products".to_owned()),
            field: "updated_at".to_owned(),
            format: RuleFormat::Date,
        },
        CloudFieldRule::Format {
            dataset: Some("products".to_owned()),
            field: "url".to_owned(),
            format: RuleFormat::Url,
        },
        CloudFieldRule::Format {
            dataset: Some("products".to_owned()),
            field: "seller_email".to_owned(),
            format: RuleFormat::Email,
        },
        CloudFieldRule::Range {
            dataset: Some("products".to_owned()),
            field: "price".to_owned(),
            min: Some(0.01),
            max: Some(10_000.0),
        },
        CloudFieldRule::RowCount {
            dataset: Some("products".to_owned()),
            min: Some(4),
            max: Some(100),
        },
    ];

    // 1. Passing run: 100 rows streamed in memory
    let mut evaluator =
        QualityEvaluator::compile(&datasets, Some("products"), &rules).expect("compile");
    for idx in 0..100 {
        let url_val = if idx % 4 == 0 {
            json!(null)
        } else {
            json!(format!("https://shop.example/items/{idx}"))
        };
        evaluator.observe_row(
            "products",
            &json!({
                "sku": format!("SKU-{idx:04}"),
                "price": 19.99,
                "stock": idx,
                "updated_at": "2026-12-16T10:30:00Z",
                "url": url_val,
                "seller_email": "ops@shop.example"
            }),
        );
    }
    let summary = evaluator.finish();
    assert_eq!(summary.verdict, QualityVerdict::Verified);
    assert_eq!(summary.row_count, 100);
    assert_eq!(summary.rejected_count, 0);
    assert_eq!(summary.datasets[0].schema_rejected_count, Some(0));

    // Confirm zero-data-retention safety: serialized summary contains zero scraped values!
    let serialized = serde_json::to_string(&summary).expect("serialize summary");
    assert!(!serialized.contains("SKU-0001"));
    assert!(!serialized.contains("ops@shop.example"));
    assert!(!serialized.contains("https://shop.example"));

    // 2. Failing run: bad schema pattern, bad date, bad email, out-of-range price, low filled rate, low row count
    let mut bad = QualityEvaluator::compile(&datasets, Some("products"), &rules).expect("compile");
    bad.observe_row(
        "products",
        &json!({
            "sku": "bad_lowercase_sku",
            "price": -5.0,
            "stock": 1,
            "updated_at": "2026-02-30",
            "url": null,
            "seller_email": "not-an-email"
        }),
    );
    bad.observe_row(
        "products",
        &json!({
            "sku": "OK-2",
            "price": 10.0,
            "stock": 2,
            "updated_at": "2026-12-16",
            "url": "ftp://wrong-scheme.example",
            "seller_email": "valid@shop.example"
        }),
    );
    let bad_summary = bad.finish();
    assert_eq!(bad_summary.verdict, QualityVerdict::Rejected);
    assert_eq!(bad_summary.row_count, 2);
    assert_eq!(bad_summary.rejected_count, 2);
    assert_eq!(bad_summary.datasets[0].schema_rejected_count, Some(1));
    assert!(
        bad_summary.datasets[0]
            .rules
            .iter()
            .any(|r| matches!(r, FieldRuleQualitySummary::Filled { passed: false, .. }))
    );
    assert!(
        bad_summary.datasets[0]
            .rules
            .iter()
            .any(|r| matches!(r, FieldRuleQualitySummary::RowCount { passed: false, .. }))
    );
}

#[test]
fn evaluator_accurately_tracks_null_and_empty_counts_for_non_rule_fields_across_rows() {
    let mut evaluator = QualityEvaluator::compile(&[], None, &[]).expect("compile empty");
    // Row 1 has `sku` and `note`, omits `late_field`
    evaluator.observe_row("default", &json!({"sku": "A-1", "note": "present"}));
    // Row 2 has `sku` and introduces `late_field`, omits `note` (absent -> null_count += 1)
    evaluator.observe_row(
        "default",
        &json!({"sku": "A-2", "late_field": "first-seen"}),
    );
    // Row 3 has `sku`, empty `note`, and explicit null `late_field`
    evaluator.observe_row(
        "default",
        &json!({"sku": "A-3", "note": "   ", "late_field": null}),
    );

    let summary = evaluator.finish();
    assert_eq!(summary.verdict, QualityVerdict::NotChecked);
    assert_eq!(summary.row_count, 3);
    let fields = &summary.datasets[0].fields;

    let find = |name: &str| {
        fields
            .iter()
            .find(|f| f.field == name)
            .unwrap_or_else(|| panic!("missing field summary `{name}`"))
    };
    let sku = find("sku");
    assert_eq!((sku.null_count, sku.empty_count), (0, 0));

    let note = find("note");
    assert_eq!(
        (note.null_count, note.empty_count),
        (1, 1),
        "absent on row 2 => null_count=1; whitespace on row 3 => empty_count=1"
    );

    let late = find("late_field");
    assert_eq!(
        (late.null_count, late.empty_count),
        (2, 0),
        "absent on row 1 (backfilled) + null on row 3 => null_count=2"
    );
}

#[test]
fn evaluator_returns_not_checked_when_no_schema_or_rules_are_declared() {
    let mut evaluator = QualityEvaluator::compile(&[], None, &[]).expect("compile empty");
    assert!(!evaluator.has_checks());
    evaluator.observe_row("default", &json!({"title": "Hello"}));
    let summary = evaluator.finish();
    assert_eq!(summary.verdict, QualityVerdict::NotChecked);
    assert_eq!(summary.row_count, 1);
    assert_eq!(summary.rejected_count, 0);
    assert_eq!(summary.datasets[0].schema_rejected_count, None);
}
