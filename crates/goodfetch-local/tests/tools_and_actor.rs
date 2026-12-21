use std::collections::{BTreeMap, HashSet};
use std::path::Path;

use clap::Parser;
use goodfetch_core::digest::{DigestInputFile, recipe_tree_digest};
use goodfetch_core::{CliContext, ConfigPaths, CredentialStoreMode, ExitCode, OutputMode};
use goodfetch_local::actor::{ActorArgs, ActorSubcommand, execute_actor};
use goodfetch_local::cloud_sim::CloudSimServer;
use goodfetch_local::doctor::{collect_doctor_report, collect_doctor_report_with_env};
use goodfetch_local::init::{InitArgs, available_starters, execute_init};
use goodfetch_local::manifest::{MadeOf, Product};
use goodfetch_local::secrets::GOODFETCH_CLOUD_TOKEN_ENV;
use goodfetch_local::skill::{HelpArgs, dispatch_help};
use goodfetch_local::validate::{ValidateArgs, ValidateError, execute_validate};
use secrecy::ExposeSecret;
use serde::Deserialize;
use serde_json::json;
use tempfile::TempDir;

#[derive(Parser)]
struct TestInitCli {
    #[command(flatten)]
    init: InitArgs,
}

#[test]
fn init_catalog_orders_all_12_starters_defaults_to_browser_scaffolds_distinct_files_and_never_overwrites()
 {
    let starters = available_starters();
    let names: Vec<&str> = starters.iter().map(|s| s.name).collect();
    assert_eq!(
        names,
        vec![
            "browser",
            "crawl",
            "crawlee-cheerio",
            "crawlee-beautifulsoup",
            "scrapy",
            "fetch-cheerio",
            "requests-beautifulsoup",
            "crawlee-playwright",
            "playwright",
            "pydantic-ai",
            "langgraph",
            "empty",
        ],
        "all 12 public Starters must appear in canonical order with browser/crawl first and empty last"
    );

    // Default template is `browser`, and `--force` does not exist on InitArgs
    let parsed_default = TestInitCli::try_parse_from(["init"]).expect("parse default init");
    assert_eq!(parsed_default.init.template, "browser");
    assert!(
        TestInitCli::try_parse_from(["init", "--force"]).is_err(),
        "`--force` must not be accepted on `goodfetch init`"
    );

    // `empty` must NOT support rust; `browser`/`crawl` support typescript, python, rust
    let empty_meta = starters
        .iter()
        .find(|s| s.name == "empty")
        .expect("empty starter");
    assert_eq!(empty_meta.languages, &["typescript", "python"]);

    // `langgraph` is TypeScript-only and `playwright` is Python-only (matching the Starters catalogue).
    let langgraph_meta = starters
        .iter()
        .find(|s| s.name == "langgraph")
        .expect("langgraph starter");
    assert_eq!(langgraph_meta.languages, &["typescript"]);
    assert_eq!(langgraph_meta.default_language, "typescript");

    let playwright_meta = starters
        .iter()
        .find(|s| s.name == "playwright")
        .expect("playwright starter");
    assert_eq!(playwright_meta.languages, &["python"]);
    assert_eq!(playwright_meta.default_language, "python");

    let bad_lang_tmp = TempDir::new().expect("tempdir bad lang");
    let err_lg_py = execute_init(&InitArgs {
        dir: Some(bad_lang_tmp.path().join("lg-py")),
        template: "langgraph".to_owned(),
        language: Some("python".to_owned()),
        name: None,
        list: false,
    })
    .expect_err("langgraph must refuse python");
    assert_eq!(err_lg_py.error_code(), "unsupported_language");
    assert_eq!(err_lg_py.exit_code(), ExitCode::InvalidInput);

    let err_pw_ts = execute_init(&InitArgs {
        dir: Some(bad_lang_tmp.path().join("pw-ts")),
        template: "playwright".to_owned(),
        language: Some("typescript".to_owned()),
        name: None,
        list: false,
    })
    .expect_err("playwright must refuse typescript");
    assert_eq!(err_pw_ts.error_code(), "unsupported_language");
    assert_eq!(err_pw_ts.exit_code(), ExitCode::InvalidInput);

    let tmp = TempDir::new().expect("tempdir");
    let mut ts_sources = HashSet::new();
    let mut py_sources = HashSet::new();

    // Scaffold and validate EVERY (template, language) combination offline!
    for starter in starters {
        for &lang in starter.languages {
            let slug = format!("s-{}-{}", starter.name, lang);
            let dir = tmp.path().join(&slug);
            let report = execute_init(&InitArgs {
                dir: Some(dir.clone()),
                template: starter.name.to_owned(),
                language: Some(lang.to_owned()),
                name: None,
                list: false,
            })
            .unwrap_or_else(|err| panic!("init {} / {} failed: {err}", starter.name, lang));

            assert_eq!(report.template, starter.name);
            assert_eq!(report.language, lang);
            assert!(
                dir.join("AGENTS.md").is_file(),
                "{} / {} must include AGENTS.md",
                starter.name,
                lang
            );
            let ignore_text =
                std::fs::read_to_string(dir.join(".goodfetchignore")).expect("read ignore");
            assert!(
                ignore_text.lines().any(|l| l.trim() == "storage/"),
                ".goodfetchignore must include storage/"
            );

            if starter.uses_engine {
                assert!(
                    !dir.join("README.md").exists(),
                    "engine starter {} / {} keeps layout without README.md",
                    starter.name,
                    lang
                );
                assert!(
                    dir.join("input.schema.json").is_file(),
                    "engine starter {} / {} must include input.schema.json",
                    starter.name,
                    lang
                );
            } else {
                assert_eq!(
                    report.name, starter.name,
                    "default third-party starter init must preserve mirrored manifest name"
                );
                let readme = std::fs::read_to_string(dir.join("README.md")).unwrap_or_else(|err| {
                    panic!(
                        "third-party starter {} / {} must emit README.md: {err}",
                        starter.name, lang
                    )
                });
                assert!(
                    readme.contains(
                        "Goodfetch tests this Starter every day. The framework belongs to its authors."
                    ),
                    "{} / {} README.md missing required attribution notice",
                    starter.name,
                    lang
                );
                if starter.name == "scrapy" {
                    assert!(
                        readme.contains("Scrapy is a trademark of Zyte Group Limited."),
                        "scrapy README.md missing Zyte trademark attribution"
                    );
                }

                assert!(
                    !dir.join("input.schema.json").exists(),
                    "third-party starter {} / {} must not emit synthetic input.schema.json",
                    starter.name,
                    lang
                );
                let sample_raw = std::fs::read_to_string(dir.join("input.sample.json"))
                    .unwrap_or_else(|err| {
                        panic!(
                            "third-party starter {} / {} must emit input.sample.json: {err}",
                            starter.name, lang
                        )
                    });
                let sample_json: serde_json::Value = serde_json::from_str(&sample_raw)
                    .expect("input.sample.json must be valid JSON");
                assert!(
                    sample_json.is_object(),
                    "{} / {} input.sample.json must be a JSON object",
                    starter.name,
                    lang
                );

                if matches!(starter.name, "crawlee-playwright" | "playwright") {
                    assert!(
                        dir.join("Dockerfile").is_file(),
                        "{} / {} must include Dockerfile",
                        starter.name,
                        lang
                    );
                }
                if matches!(starter.name, "pydantic-ai" | "langgraph") {
                    let cloud_toml = std::fs::read_to_string(dir.join("goodfetch-cloud.toml"))
                        .expect("read goodfetch-cloud.toml");
                    assert!(
                        !cloud_toml.contains("handed"),
                        "{} / {} must not force access.handed so local-stub works offline",
                        starter.name,
                        lang
                    );
                }
            }

            match lang {
                "typescript" => {
                    assert!(dir.join("package.json").is_file());
                    assert!(dir.join("package-lock.json").is_file());
                    assert!(dir.join("src/main.ts").is_file());
                    assert!(dir.join("src/main.test.ts").is_file());
                    let lock_raw =
                        std::fs::read_to_string(dir.join("package-lock.json")).expect("read lock");
                    let lock_json: serde_json::Value = serde_json::from_str(&lock_raw)
                        .expect("package-lock.json must be valid JSON");
                    assert_eq!(lock_json["lockfileVersion"], 3);
                    if !starter.uses_engine {
                        let pkg_raw =
                            std::fs::read_to_string(dir.join("package.json")).expect("read pkg");
                        let pkg_json: serde_json::Value = serde_json::from_str(&pkg_raw)
                            .expect("package.json must be valid JSON");
                        for section in ["dependencies", "devDependencies"] {
                            if let Some(map) = pkg_json.get(section).and_then(|v| v.as_object()) {
                                for (dep, ver) in map {
                                    let ver_str = ver.as_str().expect("dep version string");
                                    assert!(
                                        !ver_str.starts_with('^')
                                            && !ver_str.starts_with('~')
                                            && !ver_str.starts_with('>')
                                            && !ver_str.starts_with('<'),
                                        "{} / {} package.json {section}.{dep} must be exact-pinned, got `{ver_str}`",
                                        starter.name,
                                        lang
                                    );
                                }
                            }
                        }
                        if starter.name != "empty" {
                            let packages_count = lock_json["packages"]
                                .as_object()
                                .map_or(0, serde_json::Map::len);
                            assert!(
                                packages_count > 1,
                                "{} / {} package-lock.json must contain real resolved packages, got {packages_count}",
                                starter.name,
                                lang
                            );
                        }
                        let src =
                            std::fs::read_to_string(dir.join("src/main.ts")).expect("read main.ts");
                        if starter.name == "langgraph" {
                            assert!(
                                pkg_raw.contains("@langchain/langgraph"),
                                "langgraph package.json must depend on @langchain/langgraph: {pkg_raw}"
                            );
                            assert!(
                                src.contains("@langchain/langgraph"),
                                "langgraph src/main.ts must import @langchain/langgraph: {src}"
                            );
                        }
                        assert!(
                            ts_sources.insert(src),
                            "third-party TS starter `{}` must have distinct code",
                            starter.name
                        );
                    }
                }
                "python" => {
                    assert!(dir.join("pyproject.toml").is_file());
                    assert!(dir.join("uv.lock").is_file());
                    assert!(dir.join("main.py").is_file());
                    assert!(dir.join("test_main.py").is_file());
                    if !starter.uses_engine {
                        let pyproject_raw = std::fs::read_to_string(dir.join("pyproject.toml"))
                            .expect("read pyproject.toml");
                        let pyproject_doc: toml_edit::DocumentMut =
                            pyproject_raw.parse().expect("parse pyproject.toml");
                        if let Some(deps) = pyproject_doc
                            .get("project")
                            .and_then(|p| p.get("dependencies"))
                            .and_then(|d| d.as_array())
                        {
                            for item in deps {
                                let spec = item.as_str().expect("dep spec string");
                                assert!(
                                    spec.contains("==")
                                        && !spec.contains(">=")
                                        && !spec.contains('^'),
                                    "{} / {} pyproject.toml dep `{spec}` must be exact-pinned with `==`",
                                    starter.name,
                                    lang
                                );
                            }
                        }
                        let lock_raw =
                            std::fs::read_to_string(dir.join("uv.lock")).expect("read uv.lock");
                        assert!(
                            lock_raw.contains("version = 1"),
                            "{} / {} uv.lock must be a valid uv lockfile",
                            starter.name,
                            lang
                        );
                        if starter.name != "empty" {
                            assert!(
                                lock_raw.matches("[[package]]").count() > 1,
                                "{} / {} uv.lock must contain real resolved packages",
                                starter.name,
                                lang
                            );
                        }
                        let src =
                            std::fs::read_to_string(dir.join("main.py")).expect("read main.py");
                        assert!(
                            py_sources.insert(src),
                            "third-party Python starter `{}` must have distinct code",
                            starter.name
                        );
                    }
                }
                "rust" => {
                    assert!(dir.join("Cargo.toml").is_file());
                    assert!(dir.join("Cargo.lock").is_file());
                    assert!(dir.join("src/main.rs").is_file());
                    assert!(dir.join("tests/main_test.rs").is_file());
                }
                other => panic!("unexpected language {other}"),
            }

            // Every scaffolded Starter must pass `goodfetch validate` offline with 0 warnings and a valid #1664 digest!
            let val = execute_validate(&ValidateArgs {
                dir: Some(dir.clone()),
            })
            .unwrap_or_else(|err| panic!("validate {} / {} failed: {err}", starter.name, lang));
            assert!(val.valid);
            assert!(
                val.warnings.is_empty(),
                "validate {} / {} returned unexpected warnings: {:?}",
                starter.name,
                lang,
                val.warnings
            );
            assert_eq!(val.made_of, MadeOf::Code);
            assert_eq!(val.needs_engine, starter.uses_engine);
            match starter.name {
                "browser" => assert_eq!(val.product, Some(Product::Collie)),
                "crawl" => assert_eq!(val.product, Some(Product::Foxhound)),
                _ => assert_eq!(val.product, None),
            }
            assert!(val.digest.starts_with("sha256:"));
            assert_eq!(val.digest.len(), 71);
        }
    }

    // Re-running init on an existing directory ALWAYS refuses overwriting existing files!
    let target_dir = tmp.path().join("s-crawlee-cheerio-typescript");
    let sentinel = "// user-custom-edit\n";
    std::fs::write(target_dir.join("src/main.ts"), sentinel).expect("edit main");
    let err = execute_init(&InitArgs {
        dir: Some(target_dir.clone()),
        template: "crawlee-cheerio".to_owned(),
        language: None,
        name: Some("my-scraper".to_owned()),
        list: false,
    })
    .expect_err("must refuse overwrite");
    assert_eq!(err.exit_code(), ExitCode::InvalidInput);
    assert_eq!(
        std::fs::read_to_string(target_dir.join("src/main.ts")).expect("read main"),
        sentinel
    );

    // Independent digest check on one starter
    let collected = goodfetch_core::ignore::collect_directory_files(&target_dir).expect("walk");
    let inputs: Vec<DigestInputFile<'_>> = collected
        .iter()
        .map(|f| DigestInputFile {
            path: &f.path,
            bytes: &f.bytes,
        })
        .collect();
    let expected_digest = recipe_tree_digest(&inputs, false).expect("digest");
    let val = execute_validate(&ValidateArgs {
        dir: Some(target_dir),
    })
    .expect("validate");
    assert_eq!(val.digest, expected_digest.digest);
}

#[derive(Debug, Deserialize)]
struct StartersSyncManifest {
    schema_version: u32,
    source_commit: String,
    license: String,
    starters: Vec<StarterSyncEntry>,
}

#[derive(Debug, Deserialize)]
struct StarterSyncEntry {
    language: String,
    name: String,
    file_count: usize,
    digest: String,
}

#[test]
fn init_third_party_starters_match_sync_manifest_byte_for_byte_and_name_override_preserves_lockfiles()
 {
    let starters_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("starters");
    let sync_raw = std::fs::read_to_string(starters_root.join("STARTERS_SYNC.json"))
        .expect("read STARTERS_SYNC.json");
    let sync: StartersSyncManifest =
        serde_json::from_str(&sync_raw).expect("parse STARTERS_SYNC.json");
    assert_eq!(sync.schema_version, 1);
    assert_eq!(sync.license, "MIT-0");
    assert_eq!(sync.source_commit.len(), 40);
    assert!(
        starters_root.join("LICENSE").is_file(),
        "mirrored starters directory must include MIT-0 LICENSE"
    );

    // Confirm 1-to-1 coverage between available_starters() third-party entries and STARTERS_SYNC.json.
    let expected_pairs: HashSet<(String, String)> = available_starters()
        .iter()
        .filter(|s| !s.uses_engine)
        .flat_map(|s| {
            s.languages
                .iter()
                .map(|lang| ((*lang).to_owned(), s.name.to_owned()))
        })
        .collect();
    let manifest_pairs: HashSet<(String, String)> = sync
        .starters
        .iter()
        .map(|e| (e.language.clone(), e.name.clone()))
        .collect();
    assert_eq!(manifest_pairs, expected_pairs);
    assert_eq!(sync.starters.len(), 11);

    let tmp = TempDir::new().expect("tempdir");

    for entry in &sync.starters {
        // Deliberately pass an unrelated directory name with `name: None` to verify byte-identical parity.
        let out_dir = tmp
            .path()
            .join(format!("unrelated-dir-{}-{}", entry.language, entry.name));
        let report = execute_init(&InitArgs {
            dir: Some(out_dir.clone()),
            template: entry.name.clone(),
            language: Some(entry.language.clone()),
            name: None,
            list: false,
        })
        .unwrap_or_else(|err| panic!("init {} / {} failed: {err}", entry.language, entry.name));

        assert_eq!(report.name, entry.name);
        assert_eq!(report.files.len(), entry.file_count);

        let val = execute_validate(&ValidateArgs {
            dir: Some(out_dir.clone()),
        })
        .unwrap_or_else(|err| panic!("validate {} / {} failed: {err}", entry.language, entry.name));
        assert!(val.valid);
        assert!(val.warnings.is_empty());
        assert_eq!(val.file_count, entry.file_count);
        assert_eq!(
            val.digest, entry.digest,
            "default init output for {}/{} must match STARTERS_SYNC.json #1664 digest",
            entry.language, entry.name
        );

        let mirror_dir = starters_root.join(&entry.language).join(&entry.name);
        let emitted_files =
            goodfetch_core::ignore::collect_directory_files(&out_dir).expect("walk emitted");
        let mirrored_files =
            goodfetch_core::ignore::collect_directory_files(&mirror_dir).expect("walk mirrored");
        assert_eq!(
            emitted_files.len(),
            mirrored_files.len(),
            "file count mismatch for {}/{}",
            entry.language,
            entry.name
        );
        for (emitted, mirrored) in emitted_files.iter().zip(mirrored_files.iter()) {
            assert_eq!(emitted.path, mirrored.path);
            assert_eq!(
                emitted.bytes, mirrored.bytes,
                "byte mismatch in {}/{}/{}",
                entry.language, entry.name, emitted.path
            );
            assert!(
                !emitted.bytes.contains(&b'\r'),
                "embedded file {}/{}/{} must use LF line endings",
                entry.language,
                entry.name,
                emitted.path
            );
        }
    }

    // Explicit `--name` rewrites ONLY `goodfetch-cloud.toml`'s top-level `name`, preserving lockfiles & all other files.
    for (template, language, raw_name, expected_name) in [
        (
            "crawlee-cheerio",
            "typescript",
            "My Custom Scraper 42!",
            "my-custom-scraper-42",
        ),
        ("pydantic-ai", "python", "team_agent", "team_agent"),
        ("empty", "typescript", "99bottles", "r-99bottles"),
    ] {
        let custom_dir = tmp.path().join(format!("custom-{template}-{language}"));
        let report = execute_init(&InitArgs {
            dir: Some(custom_dir.clone()),
            template: template.to_owned(),
            language: Some(language.to_owned()),
            name: Some(raw_name.to_owned()),
            list: false,
        })
        .unwrap_or_else(|err| panic!("custom init {template}/{language} failed: {err}"));
        assert_eq!(report.name, expected_name);

        let val = execute_validate(&ValidateArgs {
            dir: Some(custom_dir.clone()),
        })
        .unwrap_or_else(|err| panic!("validate custom {template}/{language} failed: {err}"));
        assert!(val.valid);
        assert!(val.warnings.is_empty());
        assert_eq!(val.name.as_deref(), Some(expected_name));

        let mirror_dir = starters_root.join(language).join(template);
        let custom_files =
            goodfetch_core::ignore::collect_directory_files(&custom_dir).expect("walk custom");
        let mirrored_files =
            goodfetch_core::ignore::collect_directory_files(&mirror_dir).expect("walk mirrored");
        assert_eq!(custom_files.len(), mirrored_files.len());
        for (custom, mirrored) in custom_files.iter().zip(mirrored_files.iter()) {
            assert_eq!(custom.path, mirrored.path);
            if custom.path == "goodfetch-cloud.toml" {
                let text = std::str::from_utf8(&custom.bytes).expect("utf-8 manifest");
                assert!(!custom.bytes.contains(&b'\r'));
                let doc: toml_edit::DocumentMut = text.parse().expect("parse rewritten manifest");
                assert_eq!(doc["name"].as_str(), Some(expected_name));
            } else {
                assert_eq!(
                    custom.bytes, mirrored.bytes,
                    "explicit --name must not mutate {language}/{template}/{}",
                    custom.path
                );
            }
        }
    }
}

#[test]
fn validate_reports_directory_pruned_ignore_preview_without_descending_into_ignored_trees() {
    let tmp = TempDir::new().expect("tempdir");
    let dir = tmp.path().join("preview-recipe");
    std::fs::create_dir_all(dir.join("node_modules/pkg")).expect("mkdir node_modules");
    std::fs::create_dir_all(dir.join("storage/datasets/default")).expect("mkdir storage");
    std::fs::write(
        dir.join("goodfetch-cloud.toml"),
        "name = \"preview-app\"\nmain = \"index.js\"\n",
    )
    .expect("write manifest");
    std::fs::write(dir.join("index.js"), "console.log('ok');\n").expect("write index");
    std::fs::write(dir.join(".goodfetchignore"), "storage/\n*.tmp\n").expect("write ignore");
    std::fs::write(dir.join(".env"), "SECRET=123\n").expect("write .env");
    std::fs::write(dir.join("scratch.tmp"), "temp\n").expect("write tmp");
    std::fs::write(dir.join("storage/datasets/default/000000001.json"), "{}").expect("write ds");

    // Place a symlink inside `node_modules/` to prove directory pruning never descends into ignored dirs!
    #[cfg(unix)]
    std::os::unix::fs::symlink(
        dir.join("index.js"),
        dir.join("node_modules/pkg/link-inside-ignored"),
    )
    .expect("symlink inside node_modules");

    let report = execute_validate(&ValidateArgs { dir: Some(dir) }).expect("validate succeeds");
    assert!(report.valid);
    assert!(report.warnings.is_empty());
    assert_eq!(report.ignored_count, report.ignored.len());
    assert!(
        report
            .ignored
            .iter()
            .any(|e| e.path == ".env" && e.source == "always_ignored"),
        "expected .env as always_ignored, got: {:?}",
        report.ignored
    );
    assert!(
        report
            .ignored
            .iter()
            .any(|e| e.path == "node_modules/" && e.source == "always_ignored"),
        "expected pruned node_modules/ as always_ignored, got: {:?}",
        report.ignored
    );
    assert!(
        report
            .ignored
            .iter()
            .any(|e| e.path == "storage/" && e.source == ".goodfetchignore"),
        "expected pruned storage/ as .goodfetchignore, got: {:?}",
        report.ignored
    );
    assert!(
        report
            .ignored
            .iter()
            .any(|e| e.path == "scratch.tmp" && e.source == ".goodfetchignore"),
        "expected scratch.tmp as .goodfetchignore, got: {:?}",
        report.ignored
    );
    assert!(
        !report
            .ignored
            .iter()
            .any(|e| e.path.starts_with("node_modules/pkg")),
        "ignored directory must be pruned without listing nested descendants: {:?}",
        report.ignored
    );
}

#[test]
fn validate_dispatches_step_list_and_directs_newer_format_major_to_goodfetch_upgrade() {
    let tmp = TempDir::new().expect("tempdir");

    // Newer format major ("2") fails immediately with ExitCode::InvalidInput (3) + `goodfetch upgrade`
    std::fs::write(
        tmp.path().join("goodfetch-cloud.toml"),
        "format = \"2\"\nproduct = \"foxhound\"\nentry = \"steps.json\"\n",
    )
    .expect("write v2 manifest");
    std::fs::write(
        tmp.path().join("steps.json"),
        r#"{"format":"2","steps":[]}"#,
    )
    .expect("write steps");

    let err = execute_validate(&ValidateArgs {
        dir: Some(tmp.path().to_path_buf()),
    })
    .expect_err("format 2 must fail");
    assert_eq!(err.exit_code(), ExitCode::InvalidInput);
    assert!(err.to_string().contains("goodfetch upgrade"));

    // Non-string format = 2 produces InvalidFormatType (not MissingFormat)
    std::fs::write(
        tmp.path().join("goodfetch-cloud.toml"),
        "format = 2\nproduct = \"foxhound\"\nentry = \"steps.json\"\n",
    )
    .expect("write int format manifest");
    let err_int = execute_validate(&ValidateArgs {
        dir: Some(tmp.path().to_path_buf()),
    })
    .expect_err("format = 2 must fail");
    assert_eq!(err_int.error_code(), "invalid_format");

    // Format "1" with valid v1 steps validates cleanly through `goodfetch-step-format`.
    std::fs::write(
        tmp.path().join("goodfetch-cloud.toml"),
        "format = \"1\"\nproduct = \"collie\"\nentry = \"steps.json\"\n",
    )
    .expect("write v1 manifest");
    std::fs::write(
        tmp.path().join("steps.json"),
        r#"{"format":"1","steps":[{"id":"st_1","name":"open","do":[{"id":"ac_1","kind":"go","url":"https://example.com/"}]}]}"#,
    )
    .expect("write valid v1 steps");
    let ok_v1 = execute_validate(&ValidateArgs {
        dir: Some(tmp.path().to_path_buf()),
    })
    .expect("valid v1 step list passes validate");
    assert!(ok_v1.valid);
    let step_list_val = ok_v1.step_list.expect("step_list report present");
    assert!(step_list_val.runnable_in_v1);
    assert_eq!(step_list_val.derived_sites, vec!["example.com"]);

    // Unmapped v1 construct (`hover`) fails cleanly with ExitCode::InvalidInput (3).
    std::fs::write(
        tmp.path().join("steps.json"),
        r#"{"format":"1","steps":[{"id":"st_1","name":"open","do":[{"id":"ac_1","kind":"hover","target":{"target_id":"tg_1","frames":[],"ladder":[{"kind":"css","value":".menu"}]}}]}]}"#,
    )
    .expect("write unmapped v1 steps");
    let err_unmapped = execute_validate(&ValidateArgs {
        dir: Some(tmp.path().to_path_buf()),
    })
    .expect_err("unmapped v1 construct must fail");
    assert!(matches!(err_unmapped, ValidateError::StepList(_)));
    assert_eq!(err_unmapped.exit_code(), ExitCode::InvalidInput);
    assert_eq!(err_unmapped.error_code(), "unmapped_v1_constructs");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn actor_helpers_validate_segments_prevent_kvs_shadowing_and_work_locally_and_via_cloud_sim()
{
    let tmp = TempDir::new().expect("tempdir");
    let storage_dir = tmp.path().join("storage");
    let kvs_default = storage_dir.join("key_value_stores/default");
    std::fs::create_dir_all(&kvs_default).expect("mkdir kvs");
    std::fs::write(kvs_default.join("INPUT.json"), r#"{"query":"shoes"}"#).expect("write input");

    // 1. Local storage mode (no --cloud-sim env)
    let local_env = BTreeMap::new();
    let got_input = execute_actor(
        &ActorArgs {
            action: ActorSubcommand::GetInput {
                storage_dir: Some(storage_dir.clone()),
            },
        },
        &local_env,
    )
    .await
    .expect("actor get-input local");
    assert_eq!(got_input, json!({"query": "shoes"}));

    // Reject Windows drive colons, ADS, reserved device names, trailing dots, and URL metachars!
    for bad_seg in [
        "D:evil",
        "INPUT.json:stream",
        "CON",
        "NUL.json",
        "trailing.",
        "foo?token=override",
        "foo#frag",
        "foo%20bar",
    ] {
        let err = execute_actor(
            &ActorArgs {
                action: ActorSubcommand::SetValue {
                    key: bad_seg.to_owned(),
                    value: Some("hello".to_owned()),
                    file: None,
                    store: None,
                    storage_dir: Some(storage_dir.clone()),
                },
            },
            &local_env,
        )
        .await
        .expect_err(&format!("segment `{bad_seg}` must be rejected"));
        assert_eq!(err.exit_code(), ExitCode::InvalidInput);
    }

    // KVS text -> JSON overwrite must remove extensionless sibling so newer JSON is never shadowed!
    execute_actor(
        &ActorArgs {
            action: ActorSubcommand::SetValue {
                key: "STATE".to_owned(),
                value: Some("plain-text-v1".to_owned()),
                file: None,
                store: None,
                storage_dir: Some(storage_dir.clone()),
            },
        },
        &local_env,
    )
    .await
    .expect("set plain text STATE");
    assert!(kvs_default.join("STATE").is_file());

    execute_actor(
        &ActorArgs {
            action: ActorSubcommand::SetValue {
                key: "STATE".to_owned(),
                value: Some(r#"{"cursor":2}"#.to_owned()),
                file: None,
                store: None,
                storage_dir: Some(storage_dir.clone()),
            },
        },
        &local_env,
    )
    .await
    .expect("overwrite STATE with JSON");
    assert!(
        !kvs_default.join("STATE").exists(),
        "stale extensionless sibling must be removed on JSON overwrite"
    );
    let read_back = execute_actor(
        &ActorArgs {
            action: ActorSubcommand::GetValue {
                key: "STATE".to_owned(),
                store: None,
                storage_dir: Some(storage_dir.clone()),
            },
        },
        &local_env,
    )
    .await
    .expect("get overwritten STATE");
    assert_eq!(read_back, json!({"cursor": 2}));

    let pushed = execute_actor(
        &ActorArgs {
            action: ActorSubcommand::PushData {
                data: Some(r#"{"sku":"LOCAL-1","price":9.99}"#.to_owned()),
                file: None,
                dataset: None,
                storage_dir: Some(storage_dir.clone()),
            },
        },
        &local_env,
    )
    .await
    .expect("actor push-data local");
    assert_eq!(pushed["pushed"], 1);

    // 2. Live --cloud-sim HTTP mode
    let sim_storage = tmp.path().join("sim-storage");
    let server = CloudSimServer::start(sim_storage)
        .await
        .expect("start cloud-sim");
    server.register_ephemeral_input("INPUT_TMP", br#"{"query":"from-sim"}"#.to_vec());

    let sim_env = BTreeMap::from([
        ("APIFY_IS_AT_HOME".to_owned(), "1".to_owned()),
        ("APIFY_API_BASE_URL".to_owned(), server.base_url()),
        (
            "APIFY_TOKEN".to_owned(),
            server.run_token().expose_secret().to_owned(),
        ),
        ("ACTOR_INPUT_KEY".to_owned(), "INPUT_TMP".to_owned()),
    ]);

    let sim_input = execute_actor(
        &ActorArgs {
            action: ActorSubcommand::GetInput { storage_dir: None },
        },
        &sim_env,
    )
    .await
    .expect("actor get-input via cloud-sim");
    assert_eq!(sim_input, json!({"query": "from-sim"}));

    // Overwriting an ephemeral KVS key via PUT clears stale ephemeral_inputs!
    execute_actor(
        &ActorArgs {
            action: ActorSubcommand::SetValue {
                key: "INPUT_TMP".to_owned(),
                value: Some(r#"{"query":"updated-via-put"}"#.to_owned()),
                file: None,
                store: None,
                storage_dir: None,
            },
        },
        &sim_env,
    )
    .await
    .expect("put overwrites ephemeral key");
    let sim_input_updated = execute_actor(
        &ActorArgs {
            action: ActorSubcommand::GetValue {
                key: "INPUT_TMP".to_owned(),
                store: None,
                storage_dir: None,
            },
        },
        &sim_env,
    )
    .await
    .expect("get updated ephemeral key");
    assert_eq!(sim_input_updated, json!({"query": "updated-via-put"}));

    let sim_push = execute_actor(
        &ActorArgs {
            action: ActorSubcommand::PushData {
                data: Some(r#"[{"sku":"SIM-1"},{"sku":"SIM-2"}]"#.to_owned()),
                file: None,
                dataset: None,
                storage_dir: None,
            },
        },
        &sim_env,
    )
    .await
    .expect("actor push-data via cloud-sim");
    assert_eq!(sim_push["pushed"], 2);

    server.shutdown().await;
}

#[test]
fn doctor_is_read_only_reports_auth_relay_python_and_bounds_hung_version_probes() {
    let tmp = TempDir::new().expect("tempdir");
    let cfg = tmp.path().join("never-created-cfg");
    let ctx = CliContext::new(
        ConfigPaths::from_dir(&cfg),
        OutputMode::Json,
        CredentialStoreMode::Auto,
        None,
        None,
        None,
        "0.1.0",
    );

    let report = collect_doctor_report(&ctx);
    assert!(!cfg.exists(), "doctor must be strictly read-only");
    assert_eq!(report.cli_version, "0.1.0");
    assert!(!report.os.is_empty());
    assert!(!report.arch.is_empty());
    assert!(report.runtimes.iter().any(|r| r.name == "node"));
    assert!(report.runtimes.iter().any(|r| r.name == "python3"));
    assert!(report.runtimes.iter().any(|r| r.name == "python"));
    assert!(report.runtimes.iter().any(|r| r.name == "docker"));
    assert!(report.runtimes.iter().any(|r| r.name == "podman"));
    assert!(!report.auth.profiles_file_exists);
    assert_eq!(report.auth.profile_count, 0);
    assert!(!report.relay_link.paired);
    assert_eq!(report.relay_link.status, "not_paired");

    // Populate read-only profiles.json and relay.json without touching vault/keychain
    let cfg_with_files = tmp.path().join("existing-cfg");
    std::fs::create_dir_all(&cfg_with_files).expect("mkdir cfg");
    std::fs::write(
        cfg_with_files.join("profiles.json"),
        r#"{"active_profile":"prod","profiles":{"prod":{"gateway":"https://api.goodfetch.dev"},"dev":{}}}"#,
    )
    .expect("write profiles.json");
    std::fs::write(
        cfg_with_files.join("relay.json"),
        r#"{"paired":true,"relay_url":"https://relay.goodfetch.dev"}"#,
    )
    .expect("write relay.json");

    let ctx2 = CliContext::new(
        ConfigPaths::from_dir(&cfg_with_files),
        OutputMode::Json,
        CredentialStoreMode::Auto,
        None,
        None,
        None,
        "0.1.0",
    );
    let env_map = BTreeMap::from([(
        GOODFETCH_CLOUD_TOKEN_ENV.to_owned(),
        "gft_test_token_present".to_owned(),
    )]);
    let report2 = collect_doctor_report_with_env(&ctx2, &env_map);
    assert!(report2.auth.profiles_file_exists);
    assert_eq!(report2.auth.profile_count, 2);
    assert_eq!(report2.auth.active_profile.as_deref(), Some("prod"));
    assert!(report2.auth.cloud_token_env_set);
    assert!(report2.relay_link.paired);
    assert_eq!(report2.relay_link.status, "paired");
    assert_eq!(
        report2.relay_link.relay_url.as_deref(),
        Some("https://relay.goodfetch.dev")
    );

    // Hung version probe must time out cleanly instead of stalling doctor
    #[cfg(unix)]
    {
        use goodfetch_local::doctor::probe_version_line_with_timeout;
        use std::os::unix::fs::PermissionsExt;
        use std::time::{Duration, Instant};
        let hung = tmp.path().join("hung-shim");
        std::fs::write(&hung, "#!/bin/sh\nsleep 10\n").expect("write hung shim");
        std::fs::set_permissions(&hung, std::fs::Permissions::from_mode(0o755))
            .expect("chmod hung shim");
        let started = Instant::now();
        let ver = probe_version_line_with_timeout(&hung, "--version", Duration::from_millis(150));
        assert_eq!(ver, None);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "hung probe took too long: {:?}",
            started.elapsed()
        );
    }
}

#[test]
fn dispatch_help_exercises_skill_and_summary_modes_offline() {
    let tmp = TempDir::new().expect("tempdir");
    let ctx = CliContext::new(
        ConfigPaths::from_dir(tmp.path().join("cfg")),
        OutputMode::Json,
        CredentialStoreMode::Auto,
        None,
        None,
        None,
        "0.1.0",
    );

    let skill_outcome = dispatch_help(HelpArgs { skill: true }, &ctx);
    assert_eq!(skill_outcome.exit_code, ExitCode::Success);
    assert!(skill_outcome.flags.contains(&"--skill".to_owned()));

    let summary_outcome = dispatch_help(HelpArgs { skill: false }, &ctx);
    assert_eq!(summary_outcome.exit_code, ExitCode::Success);
    assert!(!summary_outcome.flags.contains(&"--skill".to_owned()));
}
