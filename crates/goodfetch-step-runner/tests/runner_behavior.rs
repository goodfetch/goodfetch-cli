use std::collections::BTreeMap;
use std::fs;

use goodfetch_protocol::download::DownloadId;
use goodfetch_protocol::foxhound::frontier::MatchedLink;
use goodfetch_protocol::jsonrpc::RequestId;
use goodfetch_protocol::page::dialog::{Dialog, DialogHandleParams, DialogId, DialogType};
use goodfetch_protocol::page::read::{PageRead, UnreadField, UnreadReason};
use goodfetch_protocol::page::session_pages::PagePopup;
use goodfetch_protocol::page::{PageDownload, PageId, PageOpened, SessionId};
use goodfetch_step_format::{
    StepListCaps, StepListProduct, StepListValidationError, V1UnmappedConstruct,
};
use goodfetch_step_runner::{
    CompiledStepList, FORBIDDEN_V1_METHODS, MockProtocolTransport, PackageManifestConfig,
    ProtocolClient, ProtocolEvent, ProtocolTransport, RunnerDatasetDecl, RunnerFieldRule,
    RunnerRuleFormat, RunnerVerdict, STEP_RUNNER_VERSION, StepRunInput, StepRunner,
    StepRunnerError, TransportError,
};
use serde_json::{Map, Value, json};
use tempfile::tempdir;

#[tokio::test]
async fn collie_action_only_executes_native_ops_with_zero_js_and_secret_fill() {
    let steps_json = json!({
        "format": "1",
        "steps": [
            {
                "id": "st_01",
                "name": "submit_order",
                "sign_in": {
                    "page": "https://portal.example.com/login",
                    "check": null,
                    "keep": "portal_session",
                    "codes": { "to": "a code source", "source": "totp" }
                },
                "when_shows": [
                    {
                        "shows": {
                            "target_id": "tg_cookie",
                            "frames": [],
                            "ladder": [{ "kind": "css", "value": ".cookie-banner" }]
                        },
                        "do": [
                            {
                                "id": "ac_cookie",
                                "kind": "click",
                                "target": {
                                    "target_id": "tg_cookie_ok",
                                    "frames": [],
                                    "ladder": [{ "kind": "css", "value": ".cookie-accept" }]
                                }
                            }
                        ]
                    }
                ],
                "do": [
                    {
                        "id": "ac_go",
                        "kind": "go",
                        "url": "https://portal.example.com/form"
                    },
                    {
                        "id": "ac_fill_secret",
                        "kind": "fill",
                        "target": {
                            "target_id": "tg_token",
                            "frames": [],
                            "ladder": [{ "kind": "test id", "value": "api-token" }]
                        },
                        "value": "%portal_token%",
                        "input": {
                            "name": "portal_token",
                            "type": "secret",
                            "label": "Portal token",
                            "domains": ["portal.example.com"]
                        }
                    },
                    {
                        "id": "ac_press",
                        "kind": "press",
                        "key": "Enter",
                        "target": null
                    },
                    {
                        "id": "ac_wait_el",
                        "kind": "wait for element",
                        "target": {
                            "target_id": "tg_ready",
                            "frames": [],
                            "ladder": [{ "kind": "css", "value": ".ready" }]
                        },
                        "state": "visible"
                    },
                    {
                        "id": "ac_wait_url",
                        "kind": "wait for url",
                        "matches": "https://portal.example.com/done*"
                    },
                    {
                        "id": "ac_wait_resp",
                        "kind": "wait for response",
                        "matches": "https://portal.example.com/api/*"
                    },
                    {
                        "id": "ac_dialog",
                        "kind": "dialog",
                        "answer": "accept",
                        "text": "confirmed"
                    },
                    {
                        "id": "ac_download",
                        "kind": "download",
                        "target": {
                            "target_id": "tg_dl",
                            "frames": [],
                            "ladder": [{ "kind": "css", "value": "a.receipt" }]
                        },
                        "name": "receipt.pdf"
                    },
                    {
                        "id": "ac_tab",
                        "kind": "switch tab",
                        "to": "newest"
                    },
                    {
                        "id": "ac_ask",
                        "kind": "ask",
                        "question": "Approve final step"
                    }
                ]
            }
        ]
    })
    .to_string();

    let compiled = CompiledStepList::compile(
        &steps_json,
        PackageManifestConfig::default(),
        &StepListCaps::default(),
    )
    .expect("valid v1 collie step list");
    assert_eq!(compiled.product, StepListProduct::Collie);

    let storage = tempdir().expect("temp storage");
    let transport = MockProtocolTransport::new();
    transport.push_event(ProtocolEvent::DialogHandle {
        request_id: RequestId::Number(77),
        params: DialogHandleParams {
            id: RequestId::Number(1),
            dialog_id: DialogId("dlg-1".to_owned()),
            page_id: PageId("page-3".to_owned()),
            dialog: Dialog {
                kind: DialogType::Prompt,
                message: "Confirm?".to_owned(),
                default_value: String::new(),
            },
        },
    });
    transport.push_event(ProtocolEvent::PageDownload {
        download_id: Some(DownloadId("run-0001.download-1".to_owned())),
        event: PageDownload {
            page_id: PageId("page-3".to_owned()),
            url: "https://portal.example.com/receipt.pdf".to_owned(),
            suggested_filename: "receipt.pdf".to_owned(),
        },
    });
    transport.push_event(ProtocolEvent::PagePopup(PagePopup {
        page_id: PageId("page-3".to_owned()),
        popup: PageOpened {
            page_id: PageId("page-popup-1".to_owned()),
            session_id: SessionId("sess-2".to_owned()),
        },
    }));

    let report = StepRunner::execute(
        &compiled,
        StepRunInput {
            storage_dir: Some(storage.path().to_path_buf()),
            ..Default::default()
        },
        &transport,
    )
    .await
    .expect("collie execution succeeds");

    assert_eq!(report.product, StepListProduct::Collie);
    assert_eq!(report.step_runner_version, STEP_RUNNER_VERSION);
    assert_eq!(report.allowed_domains, vec!["portal.example.com"]);
    assert_eq!(report.downloads_saved.len(), 1);
    assert_eq!(transport.call_count("run.start"), 1);
    assert_eq!(transport.call_count("crawl.start"), 0);
    assert_eq!(transport.call_count("session.on_login"), 1);
    assert_eq!(transport.call_count("session.save_identity"), 1);
    assert_eq!(transport.call_count("page.on_dialog"), 1);
    assert_eq!(transport.call_count("dialog.accept"), 1);
    assert_eq!(transport.call_count("download.save_as"), 1);
    assert_eq!(transport.call_count("page.keyboard.press"), 1);
    assert_eq!(transport.call_count("locator.wait_for"), 1);
    assert_eq!(transport.call_count("page.wait_for_url"), 1);
    assert_eq!(transport.call_count("page.wait_for_response"), 1);
    assert_eq!(transport.call_count("page.pause"), 1);

    // Zero page JS injection methods ever called.
    for forbidden in FORBIDDEN_V1_METHODS {
        assert_eq!(
            transport.call_count(forbidden),
            0,
            "forbidden v1 method `{forbidden}` must never be called"
        );
    }
    assert_eq!(transport.forbidden_attempts(), 0);

    // Verify `run.start` enforces `egress.allowed_domains` and `locator.fill` binds `secret`.
    let calls = transport.calls();
    let run_start = calls
        .iter()
        .find(|c| c.method == "run.start")
        .expect("run.start called");
    assert_eq!(
        run_start.params.pointer("/settings/egress.allowed_domains"),
        Some(&json!(["portal.example.com"]))
    );
    let fill_call = calls
        .iter()
        .find(|c| c.method == "locator.fill")
        .expect("locator.fill called");
    assert_eq!(
        fill_call.params.get("secret").and_then(Value::as_str),
        Some("portal_token")
    );
}

#[tokio::test]
async fn forbidden_v1_methods_are_hard_refused_by_client_and_transport() {
    let transport = MockProtocolTransport::new();
    let client = ProtocolClient::new(&transport);

    for method in FORBIDDEN_V1_METHODS {
        let err = client
            .call_raw(method, json!({}))
            .await
            .expect_err("client must refuse forbidden JS injection method");
        assert!(matches!(err, TransportError::ForbiddenMethod { .. }));

        let direct_err = transport
            .call(method, json!({}))
            .await
            .expect_err("transport must also refuse forbidden JS injection method");
        assert!(matches!(direct_err, TransportError::ForbiddenMethod { .. }));
    }
    assert_eq!(transport.forbidden_attempts(), 3);
}

#[tokio::test]
async fn foxhound_extract_follow_carry_clean_and_streaming_quality() {
    let steps_json = json!({
        "format": "1",
        "seeds": [
            { "url": "https://shop.example.com/catalog", "label": "listing" }
        ],
        "steps": [
            {
                "id": "st_listing",
                "name": "listing",
                "extract": [
                    {
                        "dataset": "categories",
                        "fields": {
                            "category": {
                                "id": "fd_cat",
                                "target_id": "tg_cat",
                                "frames": [],
                                "ladder": [{ "kind": "css", "value": "h1.category" }],
                                "read": { "kind": "text" },
                                "type": "text",
                                "required": true,
                                "clean": [{ "kind": "trim" }],
                                "identifies": false
                            }
                        }
                    }
                ],
                "follow": [
                    {
                        "links": "a.product",
                        "label": "detail",
                        "include": ["/products/"],
                        "exclude": ["/products/draft"],
                        "carry": ["category"]
                    }
                ]
            },
            {
                "id": "st_detail",
                "name": "detail",
                "extract": [
                    {
                        "dataset": "products",
                        "fields": {
                            "title": {
                                "id": "fd_title",
                                "target_id": "tg_title",
                                "frames": [],
                                "ladder": [{ "kind": "css", "value": "h1.title" }],
                                "read": { "kind": "text" },
                                "type": "text",
                                "required": true,
                                "clean": [{ "kind": "trim" }, { "kind": "collapse spaces" }],
                                "identifies": false
                            },
                            "price": {
                                "id": "fd_price",
                                "target_id": "tg_price",
                                "frames": [],
                                "ladder": [{ "kind": "css", "value": ".price" }],
                                "read": { "kind": "text" },
                                "type": "number",
                                "required": true,
                                "clean": [{ "kind": "number", "decimal": "," }],
                                "identifies": false
                            },
                            "released": {
                                "id": "fd_date",
                                "target_id": "tg_date",
                                "frames": [],
                                "ladder": [{ "kind": "css", "value": ".released" }],
                                "read": { "kind": "text" },
                                "type": "date",
                                "required": true,
                                "clean": [{ "kind": "date", "order": "day first" }],
                                "identifies": false
                            },
                            "page_url": {
                                "id": "fd_url",
                                "context": "url",
                                "type": "url",
                                "required": true,
                                "clean": [],
                                "identifies": true
                            }
                        }
                    }
                ]
            }
        ]
    })
    .to_string();

    let manifest = PackageManifestConfig {
        datasets: vec![RunnerDatasetDecl {
            name: "products".to_owned(),
            schema: Some(json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "required": ["title", "price", "released", "page_url"],
                "properties": {
                    "title": { "type": "string" },
                    "price": { "type": "number" },
                    "released": { "type": "string" },
                    "page_url": { "type": "string" },
                    "category": { "type": "string" }
                }
            })),
            key: vec!["page_url".to_owned()],
        }],
        primary_dataset: Some("products".to_owned()),
        field_rules: vec![
            RunnerFieldRule::Required {
                dataset: Some("products".to_owned()),
                field: "title".to_owned(),
            },
            RunnerFieldRule::Format {
                dataset: Some("products".to_owned()),
                field: "released".to_owned(),
                format: RunnerRuleFormat::Date,
            },
            RunnerFieldRule::Range {
                dataset: Some("products".to_owned()),
                field: "price".to_owned(),
                min: Some(1.0),
                max: Some(1000.0),
            },
            RunnerFieldRule::RowCount {
                dataset: Some("products".to_owned()),
                min: Some(1),
                max: Some(10),
            },
        ],
        declared_sites: vec!["shop.example.com".to_owned()],
        settings: Map::new(),
    };

    let compiled = CompiledStepList::compile(&steps_json, manifest, &StepListCaps::default())
        .expect("compile foxhound crawl");
    assert_eq!(compiled.product, StepListProduct::Foxhound);

    let transport = MockProtocolTransport::new();
    transport.push_page_read_for_url(
        "https://shop.example.com/catalog",
        PageRead {
            values: serde_json::from_value(json!({ "category": "  Outerwear  " })).expect("map"),
            unread: Vec::new(),
        },
    );
    transport.set_links_for_url(
        "https://shop.example.com/catalog",
        vec![
            MatchedLink {
                href: Some("/products/jacket".to_owned()),
                url: Some("https://shop.example.com/products/jacket".to_owned()),
                text: "Jacket".to_owned(),
                attributes: BTreeMap::new(),
            },
            MatchedLink {
                href: Some("/products/draft-item".to_owned()),
                url: Some("https://shop.example.com/products/draft-item".to_owned()),
                text: "Draft".to_owned(),
                attributes: BTreeMap::new(),
            },
            MatchedLink {
                href: Some("https://evil.example/products/hijack".to_owned()),
                url: Some("https://evil.example/products/hijack".to_owned()),
                text: "Cross-host".to_owned(),
                attributes: BTreeMap::new(),
            },
        ],
    );
    transport.push_page_read_for_url(
        "https://shop.example.com/products/jacket",
        PageRead {
            values: serde_json::from_value(json!({
                "title": "  Rain   Jacket  ",
                "price": "€ 49,95",
                "released": "31/12/2026"
            }))
            .expect("map"),
            unread: Vec::new(),
        },
    );

    let report = StepRunner::execute(&compiled, StepRunInput::default(), &transport)
        .await
        .expect("foxhound crawl succeeds");

    assert_eq!(report.product, StepListProduct::Foxhound);
    assert_eq!(transport.call_count("crawl.start"), 1);
    assert_eq!(transport.call_count("run.start"), 0);
    // Only the allowed non-draft in-domain link was enqueued (cross-host and draft excluded).
    assert_eq!(transport.call_count("crawl_request.enqueue"), 1);
    assert_eq!(report.quality.verdict, RunnerVerdict::Verified);
    assert_eq!(report.emitted_rows.len(), 2);

    let product_row = &report.emitted_rows[1];
    assert_eq!(product_row.get("title"), Some(&json!("Rain Jacket")));
    assert_eq!(product_row.get("price"), Some(&json!(49.95)));
    assert_eq!(product_row.get("released"), Some(&json!("2026-12-31")));
    assert_eq!(product_row.get("category"), Some(&json!("Outerwear")));
    assert_eq!(
        product_row.get("page_url"),
        Some(&json!("https://shop.example.com/products/jacket"))
    );

    // Now test streaming rejection when range fails (`price` out of bounds).
    let transport_bad = MockProtocolTransport::new();
    transport_bad.push_page_read_for_url(
        "https://shop.example.com/catalog",
        PageRead {
            values: serde_json::from_value(json!({ "category": "Outerwear" })).expect("map"),
            unread: Vec::new(),
        },
    );
    transport_bad.set_links_for_url(
        "https://shop.example.com/catalog",
        vec![MatchedLink {
            href: Some("/products/jacket".to_owned()),
            url: Some("https://shop.example.com/products/jacket".to_owned()),
            text: "Jacket".to_owned(),
            attributes: BTreeMap::new(),
        }],
    );
    transport_bad.push_page_read_for_url(
        "https://shop.example.com/products/jacket",
        PageRead {
            values: serde_json::from_value(json!({
                "title": "Overpriced",
                "price": "€ 9999,00",
                "released": "31/12/2026"
            }))
            .expect("map"),
            unread: Vec::new(),
        },
    );
    let bad_report = StepRunner::execute(&compiled, StepRunInput::default(), &transport_bad)
        .await
        .expect("run finishes with rejected verdict");
    assert_eq!(bad_report.quality.verdict, RunnerVerdict::Rejected);
    assert_eq!(bad_report.quality.rejected_count, 1);
}

#[tokio::test]
async fn egress_blocks_out_of_domain_input_and_data_api_next_address() {
    // Part A: out-of-domain `%url%` input refused before any `page.goto`.
    let go_steps = json!({
        "format": "1",
        "steps": [
            {
                "id": "st_1",
                "name": "open",
                "do": [
                    {
                        "id": "ac_go",
                        "kind": "go",
                        "url": "%target_url%",
                        "input": {
                            "name": "target_url",
                            "type": "url",
                            "label": "Target URL",
                            "required": true,
                            "domains": ["shop.example.com"]
                        }
                    }
                ]
            }
        ]
    })
    .to_string();
    let compiled_go = CompiledStepList::compile(
        &go_steps,
        PackageManifestConfig::default(),
        &StepListCaps::default(),
    )
    .expect("valid step list");
    let mut inputs = Map::new();
    inputs.insert("target_url".to_owned(), json!("https://evil.example/steal"));
    let transport_a = MockProtocolTransport::new();
    let err = StepRunner::execute(
        &compiled_go,
        StepRunInput {
            inputs,
            ..Default::default()
        },
        &transport_a,
    )
    .await
    .expect_err("out-of-domain URL must be refused");
    assert!(matches!(err, StepRunnerError::EgressRefused { .. }));
    assert_eq!(transport_a.call_count("page.goto"), 0);

    // Part B: `data API` `"next address"` pointing outside `allowed_domains` is refused!
    let api_steps = json!({
        "format": "1",
        "seeds": [
            { "url": "https://api.example.com/start", "label": "fetch_api" }
        ],
        "steps": [
            {
                "id": "st_api",
                "name": "fetch_api",
                "paginate": {
                    "by": "data API",
                    "way": "next address",
                    "url": "https://api.example.com/v1/items",
                    "next": "$.meta.next",
                    "items": "$.items",
                    "cap": 5
                }
            }
        ]
    })
    .to_string();
    let compiled_api = CompiledStepList::compile(
        &api_steps,
        PackageManifestConfig::default(),
        &StepListCaps::default(),
    )
    .expect("valid data API step list");
    assert_eq!(compiled_api.product, StepListProduct::Foxhound);

    let transport_b = MockProtocolTransport::new();
    transport_b.set_page_request_json(
        "https://api.example.com/v1/items",
        &json!({
            "items": [{ "sku": "A1" }],
            "meta": { "next": "https://evil.example/v1/exfil" }
        }),
    );
    let err_b = StepRunner::execute(&compiled_api, StepRunInput::default(), &transport_b)
        .await
        .expect_err("cross-host next address must be refused");
    assert!(matches!(err_b, StepRunnerError::EgressRefused { .. }));
    assert_eq!(transport_b.call_count("page.request"), 1);

    // Part C: in-domain `next address` succeeds across 2 pages and counts pages_fetched honestly.
    let transport_c = MockProtocolTransport::new();
    transport_c.set_page_request_json(
        "https://api.example.com/v1/items",
        &json!({
            "items": [{ "sku": "A1" }],
            "meta": { "next": "https://api.example.com/v1/items?page=2" }
        }),
    );
    transport_c.set_page_request_json(
        "https://api.example.com/v1/items?page=2",
        &json!({
            "items": [{ "sku": "A2" }],
            "meta": { "next": null }
        }),
    );
    let ok_report = StepRunner::execute(&compiled_api, StepRunInput::default(), &transport_c)
        .await
        .expect("in-domain data API pagination succeeds");
    assert_eq!(ok_report.rows_emitted, 2);
    assert_eq!(transport_c.call_count("page.request"), 2);
    assert_eq!(ok_report.pages_fetched, 3); // 1 seed page + 2 API pages
}

#[tokio::test]
async fn effect_open_and_close_skips_completed_effects_on_restart_and_for_each_uses_one_run() {
    let steps_json = json!({
        "format": "1",
        "for_each": {
            "input": {
                "name": "skus",
                "type": "list",
                "label": "SKUs",
                "default": ["SKU-1", "SKU-2", "SKU-3"]
            }
        },
        "steps": [
            {
                "id": "st_apply",
                "name": "apply_sku",
                "do": [
                    {
                        "id": "ac_open",
                        "kind": "go",
                        "url": "https://portal.example.com/items"
                    },
                    {
                        "id": "ac_fill",
                        "kind": "fill",
                        "target": {
                            "target_id": "tg_sku",
                            "frames": [],
                            "ladder": [{ "kind": "css", "value": "input[name=sku]" }]
                        },
                        "value": "%skus%"
                    },
                    {
                        "id": "ac_commit",
                        "kind": "click",
                        "target": {
                            "target_id": "tg_commit",
                            "frames": [],
                            "ladder": [{ "kind": "css", "value": "button.commit" }]
                        },
                        "effect": true
                    }
                ]
            }
        ]
    })
    .to_string();

    let compiled = CompiledStepList::compile(
        &steps_json,
        PackageManifestConfig::default(),
        &StepListCaps::default(),
    )
    .expect("valid for_each effect step list");

    let transport = MockProtocolTransport::new();
    let run1 = StepRunner::execute(
        &compiled,
        StepRunInput {
            run_id: Some("run-effect-01".to_owned()),
            ..Default::default()
        },
        &transport,
    )
    .await
    .expect("first run succeeds");

    // All 3 `for_each` items executed inside 1 single Run!
    assert_eq!(transport.call_count("run.start"), 1);
    assert_eq!(run1.items_processed, 3);
    assert_eq!(run1.effects_performed, 3);
    assert_eq!(run1.effects_skipped_from_journal, 0);
    let clicks_after_run1 = transport.call_count("locator.click");
    assert_eq!(clicks_after_run1, 3);

    // Verify deterministic effect keys include `(step_id, action_id, item_key)`.
    let effect_keys: Vec<String> = transport
        .calls()
        .iter()
        .filter(|c| c.method == "effect.open")
        .filter_map(|c| {
            c.params
                .get("key")
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .collect();
    assert_eq!(
        effect_keys,
        vec![
            "st_apply:ac_commit:item-0:SKU-1",
            "st_apply:ac_commit:item-1:SKU-2",
            "st_apply:ac_commit:item-2:SKU-3",
        ]
    );

    // Restart run against the same journal: already-completed Effects MUST be skipped!
    let run2 = StepRunner::execute(
        &compiled,
        StepRunInput {
            run_id: Some("run-effect-01".to_owned()),
            ..Default::default()
        },
        &transport,
    )
    .await
    .expect("restart skips journaled effects");
    assert_eq!(run2.effects_performed, 0);
    assert_eq!(run2.effects_skipped_from_journal, 3);
    assert_eq!(
        transport.call_count("locator.click"),
        clicks_after_run1,
        "journaled effects must not click again on restart"
    );
}

#[tokio::test]
async fn target_ladder_fallback_and_drift_preserve_target_id_through_rename_reorder_and_reuse() {
    let base_doc = json!({
        "format": "1",
        "seeds": [{ "url": "https://shop.example.com/p/1", "label": "product" }],
        "steps": [
            {
                "id": "st_prod",
                "name": "product",
                "extract": [
                    {
                        "dataset": "items",
                        "fields": {
                            "title": {
                                "id": "fd_title",
                                "target_id": "tg_title_stable",
                                "frames": [],
                                "ladder": [
                                    { "kind": "css", "value": "h1.primary-missing" },
                                    { "kind": "css", "value": "h1.fallback-ok" }
                                ],
                                "read": { "kind": "text" },
                                "type": "text",
                                "required": true,
                                "clean": [],
                                "identifies": false,
                                "fingerprint": {
                                    "kind": "heading",
                                    "label": "Product title",
                                    "text": "Sample"
                                }
                            },
                            "price": {
                                "id": "fd_price",
                                "target_id": "tg_price_stable",
                                "frames": [],
                                "ladder": [{ "kind": "css", "value": ".price" }],
                                "read": { "kind": "text" },
                                "type": "text",
                                "required": true,
                                "clean": [],
                                "identifies": false
                            }
                        }
                    }
                ]
            }
        ]
    });

    // Part A: Primary rung missing, fallback rung matches -> succeeds with 0 Drift and 0 LLM calls.
    let compiled_base = CompiledStepList::compile(
        &base_doc.to_string(),
        PackageManifestConfig::default(),
        &StepListCaps::default(),
    )
    .expect("compile base");
    let transport_fb = MockProtocolTransport::new();
    transport_fb.fail_selector("h1.primary-missing");
    let ok = StepRunner::execute(&compiled_base, StepRunInput::default(), &transport_fb)
        .await
        .expect("fallback rung succeeds");
    assert_eq!(ok.rows_emitted, 1);

    // Part B: ALL rungs of `title` missing -> emits structured Drift with `tg_title_stable`.
    let transport_drift_1 = MockProtocolTransport::new();
    transport_drift_1.push_page_read_for_url(
        "https://shop.example.com/p/1",
        PageRead {
            values: serde_json::from_value(json!({ "title": null, "price": "$10" })).expect("map"),
            unread: vec![UnreadField {
                field: "/title".to_owned(),
                reason: UnreadReason::NoElement,
                text: None,
            }],
        },
    );
    let err_1 = StepRunner::execute(&compiled_base, StepRunInput::default(), &transport_drift_1)
        .await
        .expect_err("all rungs missing must emit Drift");
    let drift_1 = match err_1 {
        StepRunnerError::Drift(d) => d,
        other => panic!("expected Drift, got {other:?}"),
    };
    assert_eq!(drift_1.step_id, "st_prod");
    assert_eq!(drift_1.target_id, "tg_title_stable");
    assert_eq!(drift_1.url.as_deref(), Some("https://shop.example.com/p/1"));
    assert_eq!(
        drift_1.fingerprint.as_ref().map(|f| f.kind.as_str()),
        Some("heading")
    );

    // Part C: Rename `title` -> `product_title` AND reorder fields (`price` before `product_title`):
    // Drift MUST still report the exact same `target_id = "tg_title_stable"`!
    let renamed_reordered = json!({
        "format": "1",
        "seeds": [{ "url": "https://shop.example.com/p/1", "label": "product" }],
        "steps": [
            {
                "id": "st_prod",
                "name": "product",
                "extract": [
                    {
                        "dataset": "items",
                        "fields": {
                            "price": {
                                "id": "fd_price",
                                "target_id": "tg_price_stable",
                                "frames": [],
                                "ladder": [{ "kind": "css", "value": ".price" }],
                                "read": { "kind": "text" },
                                "type": "text",
                                "required": true,
                                "clean": [],
                                "identifies": false
                            },
                            "product_title": {
                                "id": "fd_title",
                                "target_id": "tg_title_stable",
                                "frames": [],
                                "ladder": [
                                    { "kind": "css", "value": "h1.primary-missing" },
                                    { "kind": "css", "value": "h1.fallback-ok" }
                                ],
                                "read": { "kind": "text" },
                                "type": "text",
                                "required": true,
                                "clean": [],
                                "identifies": false,
                                "fingerprint": {
                                    "kind": "heading",
                                    "label": "Product title",
                                    "text": "Sample"
                                }
                            }
                        }
                    }
                ]
            }
        ]
    });
    let compiled_renamed = CompiledStepList::compile(
        &renamed_reordered.to_string(),
        PackageManifestConfig::default(),
        &StepListCaps::default(),
    )
    .expect("compile renamed/reordered");
    let transport_drift_2 = MockProtocolTransport::new();
    transport_drift_2.push_page_read_for_url(
        "https://shop.example.com/p/1",
        PageRead {
            values: serde_json::from_value(json!({ "price": "$10", "product_title": null }))
                .expect("map"),
            unread: vec![UnreadField {
                field: "/product_title".to_owned(),
                reason: UnreadReason::NoElement,
                text: None,
            }],
        },
    );
    let err_2 = StepRunner::execute(
        &compiled_renamed,
        StepRunInput::default(),
        &transport_drift_2,
    )
    .await
    .expect_err("renamed/reordered drift");
    let drift_2 = match err_2 {
        StepRunnerError::Drift(d) => d,
        other => panic!("expected Drift, got {other:?}"),
    };
    assert_eq!(drift_2.target_id, drift_1.target_id);
    assert_eq!(drift_2.step_id, drift_1.step_id);

    // Part D: Name reuse (deleted `title` and added a fresh `title` with new `tg_title_fresh`):
    // Drift reports the NEW `target_id`!
    let mut reused = base_doc;
    reused["steps"][0]["extract"][0]["fields"]["title"]["id"] = json!("fd_title_fresh");
    reused["steps"][0]["extract"][0]["fields"]["title"]["target_id"] = json!("tg_title_fresh");
    let compiled_reused = CompiledStepList::compile(
        &reused.to_string(),
        PackageManifestConfig::default(),
        &StepListCaps::default(),
    )
    .expect("compile name-reuse");
    let transport_drift_3 = MockProtocolTransport::new();
    transport_drift_3.push_page_read_for_url(
        "https://shop.example.com/p/1",
        PageRead {
            values: serde_json::from_value(json!({ "title": null, "price": "$10" })).expect("map"),
            unread: vec![UnreadField {
                field: "/title".to_owned(),
                reason: UnreadReason::NoElement,
                text: None,
            }],
        },
    );
    let err_3 = StepRunner::execute(
        &compiled_reused,
        StepRunInput::default(),
        &transport_drift_3,
    )
    .await
    .expect_err("reused name drift");
    let drift_3 = match err_3 {
        StepRunnerError::Drift(d) => d,
        other => panic!("expected Drift, got {other:?}"),
    };
    assert_eq!(drift_3.target_id, "tg_title_fresh");
    assert_ne!(drift_3.target_id, drift_1.target_id);
}

#[test]
fn unmapped_v1_constructs_and_newer_format_major_fail_cleanly() {
    let newer_format = json!({
        "format": "2",
        "steps": [{ "id": "st_1", "name": "start" }]
    })
    .to_string();
    let err = CompiledStepList::compile(
        &newer_format,
        PackageManifestConfig::default(),
        &StepListCaps::default(),
    )
    .err()
    .expect("format 2 must fail");
    assert!(matches!(
        err,
        StepRunnerError::Validation(StepListValidationError::UnsupportedFormatMajor { .. })
    ));
    assert!(
        err.to_string().contains("goodfetch upgrade"),
        "expected `goodfetch upgrade` hint in `{err}`"
    );

    // Every single one of the 12 unmapped v1 constructs fails cleanly before any protocol call.
    let vectors_raw = include_str!("../../goodfetch-step-format/conformance/vectors.json");
    let vectors_json: Value = serde_json::from_str(vectors_raw).expect("parse conformance vectors");
    let docs = vectors_json["vectors"].as_array().expect("vectors array");
    let mut seen_unmapped = std::collections::BTreeSet::new();
    for vec_case in docs {
        let expected = &vec_case["expected"];
        if expected["valid"].as_bool() == Some(true)
            && expected["runnableInV1"].as_bool() == Some(false)
        {
            let doc_str = serde_json::to_string(&vec_case["document"]).expect("serialize doc");
            let err_unmapped = CompiledStepList::compile(
                &doc_str,
                PackageManifestConfig::default(),
                &StepListCaps::default(),
            )
            .err()
            .expect("unmapped v1 vector must fail compile");
            match err_unmapped {
                StepRunnerError::UnmappedV1Constructs(findings) => {
                    for f in findings {
                        seen_unmapped.insert(f.construct.as_str().to_owned());
                    }
                }
                other => panic!(
                    "expected UnmappedV1Constructs for `{}`, got {other:?}",
                    vec_case["name"]
                ),
            }
        }
    }
    assert_eq!(
        seen_unmapped.len(),
        12,
        "all 12 unmapped v1 constructs covered: {seen_unmapped:?}"
    );
    assert!(seen_unmapped.contains(V1UnmappedConstruct::Hover.as_str()));
}

#[tokio::test]
async fn package_dir_stays_strictly_read_only_and_outputs_go_to_storage_dir() {
    let pkg_dir = tempdir().expect("pkg dir");
    let storage_dir = tempdir().expect("storage dir");

    fs::write(
        pkg_dir.path().join("goodfetch-cloud.toml"),
        "name = \"ro-test\"\nentry = \"steps.json\"\nformat = \"1\"\nproduct = \"foxhound\"\n\n[access]\nsites = [\"example.com\"]\n",
    )
    .expect("write manifest");
    fs::write(
        pkg_dir.path().join("steps.json"),
        json!({
            "format": "1",
            "seeds": [{ "url": "https://example.com/item", "label": "item" }],
            "steps": [{
                "id": "st_item",
                "name": "item",
                "extract": [{
                    "dataset": "items",
                    "fields": {
                        "name": {
                            "id": "fd_name",
                            "target_id": "tg_name",
                            "frames": [],
                            "ladder": [{ "kind": "css", "value": "h1" }],
                            "read": { "kind": "text" },
                            "type": "text",
                            "required": true,
                            "clean": [],
                            "identifies": false
                        }
                    }
                }]
            }]
        })
        .to_string(),
    )
    .expect("write steps.json");

    let before_entries: Vec<String> = fs::read_dir(pkg_dir.path())
        .expect("read dir")
        .filter_map(|e| e.ok().map(|x| x.file_name().to_string_lossy().into_owned()))
        .collect();

    let compiled =
        CompiledStepList::load_package_readonly(pkg_dir.path(), &StepListCaps::default())
            .expect("load read-only");
    assert_eq!(compiled.compile_metrics.manifest_reads, 1);

    let transport = MockProtocolTransport::new();
    let report = StepRunner::execute(
        &compiled,
        StepRunInput {
            storage_dir: Some(storage_dir.path().to_path_buf()),
            ..Default::default()
        },
        &transport,
    )
    .await
    .expect("run succeeds");
    assert_eq!(report.rows_emitted, 1);

    let after_entries: Vec<String> = fs::read_dir(pkg_dir.path())
        .expect("read dir")
        .filter_map(|e| e.ok().map(|x| x.file_name().to_string_lossy().into_owned()))
        .collect();
    assert_eq!(
        before_entries, after_entries,
        "package dir must never be modified"
    );
    assert!(
        storage_dir
            .path()
            .join("datasets/items/000000001.json")
            .is_file(),
        "emitted row written under storage_dir"
    );
}

#[tokio::test]
async fn take_several_retries_and_data_api_modes_behave_deterministically() {
    // 1. `take: first (per total)` + `several: list` and `several: fail` on multi-match.
    let take_doc = json!({
        "format": "1",
        "seeds": [{ "url": "https://shop.example.com/list", "label": "list" }],
        "steps": [{
            "id": "st_list",
            "name": "list",
            "extract": [{
                "dataset": "tags",
                "fields": {
                    "top_tags": {
                        "id": "fd_tags",
                        "target_id": "tg_tags",
                        "frames": [],
                        "ladder": [{ "kind": "css", "value": ".tag" }],
                        "item": {
                            "locator": { "kind": "css", "value": ".card" },
                            "several": "list"
                        },
                        "take": { "kind": "first", "n": 2, "per": "page" },
                        "read": { "kind": "text" },
                        "type": "text",
                        "required": true,
                        "clean": [{ "kind": "trim" }],
                        "identifies": false
                    }
                }
            }]
        }]
    })
    .to_string();

    let compiled = CompiledStepList::compile(
        &take_doc,
        PackageManifestConfig::default(),
        &StepListCaps::default(),
    )
    .expect("compile take/several");
    let transport = MockProtocolTransport::new();
    transport.push_page_read_for_url(
        "https://shop.example.com/list",
        PageRead {
            values: serde_json::from_value(json!({ "top_tags": ["  a ", " b ", " c "] }))
                .expect("map"),
            unread: Vec::new(),
        },
    );
    let report = StepRunner::execute(&compiled, StepRunInput::default(), &transport)
        .await
        .expect("take succeeds");
    assert_eq!(report.emitted_rows[0]["top_tags"], json!(["a", "b"]));

    // 2. `several: fail` fails on multiple matches.
    let fail_doc = take_doc.replace("\"several\":\"list\"", "\"several\":\"fail\"");
    let compiled_fail = CompiledStepList::compile(
        &fail_doc,
        PackageManifestConfig::default(),
        &StepListCaps::default(),
    )
    .expect("compile several fail");
    let transport_fail = MockProtocolTransport::new();
    transport_fail.push_page_read_for_url(
        "https://shop.example.com/list",
        PageRead {
            values: serde_json::from_value(json!({ "top_tags": ["a", "b"] })).expect("map"),
            unread: Vec::new(),
        },
    );
    let err = StepRunner::execute(&compiled_fail, StepRunInput::default(), &transport_fail)
        .await
        .expect_err("several: fail must error on > 1 match");
    assert!(matches!(err, StepRunnerError::MultipleMatches { .. }));

    // 3. `data API` cursor pagination + `infinite scroll` (`locator.scroll_collect`).
    let cursor_doc = json!({
        "format": "1",
        "seeds": [{ "url": "https://api.example.com/root", "label": "cursor_step" }],
        "steps": [{
            "id": "st_cur",
            "name": "cursor_step",
            "paginate": {
                "by": "data API",
                "way": "cursor",
                "url": "https://api.example.com/items?cursor={cursor}",
                "cursor": "$.next_cursor",
                "items": "$.data",
                "cap": 3
            }
        }]
    })
    .to_string();
    let compiled_cur = CompiledStepList::compile(
        &cursor_doc,
        PackageManifestConfig::default(),
        &StepListCaps::default(),
    )
    .expect("compile cursor");
    let transport_cur = MockProtocolTransport::new();
    transport_cur.set_page_request_json(
        "https://api.example.com/items?cursor=",
        &json!({ "data": [{ "id": 1 }], "next_cursor": "c2" }),
    );
    transport_cur.set_page_request_json(
        "https://api.example.com/items?cursor=c2",
        &json!({ "data": [{ "id": 2 }], "next_cursor": null }),
    );
    let cur_rep = StepRunner::execute(&compiled_cur, StepRunInput::default(), &transport_cur)
        .await
        .expect("cursor pagination succeeds");
    assert_eq!(cur_rep.rows_emitted, 2);

    // 4. `on_error` with `retries` + `then: skip` recovers cleanly after transient error.
    let retry_doc = json!({
        "format": "1",
        "steps": [{
            "id": "st_retry",
            "name": "retry_step",
            "do": [
                { "id": "ac_go", "kind": "go", "url": "https://portal.example.com/p" },
                {
                    "id": "ac_click",
                    "kind": "click",
                    "target": {
                        "target_id": "tg_flaky",
                        "frames": [],
                        "ladder": [{ "kind": "css", "value": "button.flaky" }]
                    },
                    "on_error": { "retries": 2, "every": 1, "then": "skip" }
                }
            ]
        }]
    })
    .to_string();
    let compiled_retry = CompiledStepList::compile(
        &retry_doc,
        PackageManifestConfig::default(),
        &StepListCaps::default(),
    )
    .expect("compile retry");
    let transport_retry = MockProtocolTransport::new();
    transport_retry.push_response(
        "locator.click",
        Err(TransportError::protocol("timeout", "transient", true)),
    );
    let retry_rep = StepRunner::execute(&compiled_retry, StepRunInput::default(), &transport_retry)
        .await
        .expect("retry succeeds on second attempt");
    assert_eq!(retry_rep.counters.actions_executed, 2);
    assert_eq!(transport_retry.call_count("locator.click"), 2);
}

#[test]
fn standalone_step_runner_binary_dry_run_and_exit_codes() {
    let bin = env!("CARGO_BIN_EXE_goodfetch-step-runner");
    let pkg = tempdir().expect("temp pkg");

    // Valid v1 package -> exit 0 + JSON plan with `step_runner_version`.
    fs::write(
        pkg.path().join("goodfetch-cloud.toml"),
        "name = \"bin-test\"\nentry = \"steps.json\"\nformat = \"1\"\nproduct = \"collie\"\n",
    )
    .expect("write manifest");
    fs::write(
        pkg.path().join("steps.json"),
        json!({
            "format": "1",
            "steps": [{
                "id": "st_1",
                "name": "open",
                "do": [{ "id": "ac_1", "kind": "go", "url": "https://example.com/" }]
            }]
        })
        .to_string(),
    )
    .expect("write steps.json");

    let out = std::process::Command::new(bin)
        .args(["--package", pkg.path().to_str().expect("utf8"), "--dry-run"])
        .output()
        .expect("run binary");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: Value = serde_json::from_slice(&out.stdout).expect("json plan");
    assert_eq!(parsed["step_runner_version"], json!(STEP_RUNNER_VERSION));
    assert_eq!(parsed["product"], json!("collie"));
    assert_eq!(parsed["allowed_domains"], json!(["example.com"]));

    // Newer format major ("2") -> exit code 3 + `goodfetch upgrade` hint!
    fs::write(
        pkg.path().join("steps.json"),
        r#"{"format":"2","steps":[{"id":"st_1","name":"s"}]}"#,
    )
    .expect("write v2");
    let out_v2 = std::process::Command::new(bin)
        .args(["--package", pkg.path().to_str().expect("utf8"), "--dry-run"])
        .output()
        .expect("run v2");
    assert_eq!(out_v2.status.code(), Some(3));
    let stderr_v2 = String::from_utf8_lossy(&out_v2.stderr);
    assert!(
        stderr_v2.contains("goodfetch upgrade"),
        "stderr: {stderr_v2}"
    );
}
