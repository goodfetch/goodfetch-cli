use std::path::PathBuf;

use goodfetch_core::digest::{DigestInputFile, recipe_tree_digest};
use serde::Deserialize;

#[derive(Deserialize)]
struct ConformanceVectorsFile {
    vectors: Vec<ConformanceVector>,
}

#[derive(Deserialize)]
struct ConformanceVector {
    name: String,
    files: Vec<VectorFile>,
    digest: Option<String>,
    refused: Option<String>,
}

#[derive(Deserialize)]
struct VectorFile {
    path: String,
    text: String,
}

#[test]
fn passes_all_13_conformance_recipe_digest_vectors() {
    let vectors_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../conformance/recipe-digest/vectors.json");
    let raw = std::fs::read_to_string(&vectors_path).expect("read conformance vectors.json");
    let parsed: ConformanceVectorsFile =
        serde_json::from_str(&raw).expect("parse conformance vectors.json");
    assert_eq!(
        parsed.vectors.len(),
        13,
        "expected all 13 conformance vectors"
    );

    for vector in &parsed.vectors {
        let entries: Vec<DigestInputFile<'_>> = vector
            .files
            .iter()
            .map(|file| DigestInputFile {
                path: file.path.as_str(),
                bytes: file.text.as_bytes(),
            })
            .collect();

        let actual = recipe_tree_digest(&entries, true);
        if let Some(expected_digest) = &vector.digest {
            let got = actual.unwrap_or_else(|err| {
                panic!(
                    "vector `{}` expected digest `{expected_digest}`, got error: {err}",
                    vector.name
                )
            });
            assert_eq!(
                &got.digest, expected_digest,
                "digest mismatch on vector `{}`",
                vector.name
            );
            assert_eq!(
                got.digest_hex,
                expected_digest
                    .strip_prefix("sha256:")
                    .expect("sha256 prefix")
            );
        } else if let Some(expected_refused) = &vector.refused {
            let err = actual.expect_err(&format!(
                "vector `{}` expected refusal naming `{expected_refused}`",
                vector.name
            ));
            assert_eq!(err.code, "recipe_invalid");
            assert_eq!(
                &err.path, expected_refused,
                "refused path mismatch on vector `{}`",
                vector.name
            );
        } else {
            panic!("vector `{}` has neither digest nor refused", vector.name);
        }
    }
}
