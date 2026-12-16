use goodfetch_core::digest::{DigestInputFile, recipe_tree_digest};
use goodfetch_core::ignore::{
    ALWAYS_IGNORED, WalkError, collect_directory_files, has_unignored_storage,
};
use goodfetch_core::paths::{ConfigPaths, write_atomic};
use tempfile::TempDir;

#[test]
fn always_ignored_cannot_be_negated_and_gitignore_is_ignored() {
    assert_eq!(ALWAYS_IGNORED.len(), 10);

    let files = [
        DigestInputFile {
            path: "goodfetch-cloud.toml",
            bytes: b"name = \"shop\"\nmain = \"src/main.ts\"\n",
        },
        DigestInputFile {
            path: ".gitignore",
            bytes: b"src/keep.ts\n",
        },
        DigestInputFile {
            path: ".goodfetchignore",
            bytes: b"*.log\n!keep.log\n!.env\n!.env.local\n!.git/HEAD\n!node_modules/pkg/index.js\n!.venv/pyvenv.cfg\n!venv/pyvenv.cfg\n!__pycache__/a.pyc\n!target/debug/app\n!dist/bundle.js\n!build/out.js\nsub/secret/\n",
        },
        DigestInputFile {
            path: "src/keep.ts",
            bytes: b"export const ok = true;\n",
        },
        DigestInputFile {
            path: "debug.log",
            bytes: b"ignored\n",
        },
        DigestInputFile {
            path: "keep.log",
            bytes: b"kept by negation\n",
        },
        DigestInputFile {
            path: ".env",
            bytes: b"SECRET=1\n",
        },
        DigestInputFile {
            path: ".env.local",
            bytes: b"SECRET=2\n",
        },
        DigestInputFile {
            path: ".git/HEAD",
            bytes: b"ref: refs/heads/main\n",
        },
        DigestInputFile {
            path: "node_modules/pkg/index.js",
            bytes: b"module.exports = 1;\n",
        },
        DigestInputFile {
            path: ".venv/pyvenv.cfg",
            bytes: b"home = /usr/bin\n",
        },
        DigestInputFile {
            path: "venv/pyvenv.cfg",
            bytes: b"home = /usr/bin\n",
        },
        DigestInputFile {
            path: "__pycache__/a.pyc",
            bytes: b"\x00\x01",
        },
        DigestInputFile {
            path: "target/debug/app",
            bytes: b"bin",
        },
        DigestInputFile {
            path: "dist/bundle.js",
            bytes: b"bundle",
        },
        DigestInputFile {
            path: "build/out.js",
            bytes: b"out",
        },
        DigestInputFile {
            path: "sub/secret/key.txt",
            bytes: b"ignored by dir rule\n",
        },
    ];

    let got = recipe_tree_digest(&files, true).expect("digest");
    assert_eq!(
        got.files,
        vec![
            ".gitignore",
            ".goodfetchignore",
            "goodfetch-cloud.toml",
            "keep.log",
            "src/keep.ts",
        ]
    );
}

#[test]
fn detects_unignored_storage_directory_accurately() {
    let without_ignore = [
        DigestInputFile {
            path: "goodfetch-cloud.toml",
            bytes: b"name = \"shop\"\n",
        },
        DigestInputFile {
            path: "storage/datasets/default/000001.json",
            bytes: b"{}\n",
        },
    ];
    assert!(has_unignored_storage(&without_ignore));

    let with_ignore = [
        DigestInputFile {
            path: "goodfetch-cloud.toml",
            bytes: b"name = \"shop\"\n",
        },
        DigestInputFile {
            path: ".goodfetchignore",
            bytes: b"storage/\n",
        },
        DigestInputFile {
            path: "storage/datasets/default/000001.json",
            bytes: b"{}\n",
        },
    ];
    assert!(!has_unignored_storage(&with_ignore));
}

#[test]
fn handles_nested_goodfetchignore_and_adversarial_globs_in_linear_time() {
    let adversarial = format!("{}z\n", "*a".repeat(40));
    let long_path = format!("src/{}x.txt", "a".repeat(80));
    let files = [
        DigestInputFile {
            path: ".goodfetchignore",
            bytes: adversarial.as_bytes(),
        },
        DigestInputFile {
            path: "src/.goodfetchignore",
            bytes: b"*.tmp\n",
        },
        DigestInputFile {
            path: long_path.as_str(),
            bytes: b"kept",
        },
        DigestInputFile {
            path: "src/scratch.tmp",
            bytes: b"drop",
        },
        DigestInputFile {
            path: "root.tmp",
            bytes: b"keep at root",
        },
    ];
    let got = recipe_tree_digest(&files, true).expect("digest");
    assert_eq!(
        got.files,
        vec![
            ".goodfetchignore",
            "root.tmp",
            "src/.goodfetchignore",
            long_path.as_str(),
        ]
    );
}

#[cfg(unix)]
#[test]
fn collect_directory_refuses_unignored_symlinks_but_skips_ignored_trees() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().expect("tempdir");
    std::fs::write(tmp.path().join("goodfetch-cloud.toml"), b"name = \"a\"\n").expect("write");
    std::fs::create_dir_all(tmp.path().join("node_modules/pkg")).expect("mkdir");
    symlink("/etc/hosts", tmp.path().join("node_modules/pkg/link")).expect("ignored symlink");

    // Symlink inside ALWAYS_IGNORED node_modules/ must NOT break collection.
    let collected = collect_directory_files(tmp.path()).expect("collect clean");
    assert_eq!(collected.len(), 1);
    assert_eq!(collected[0].path, "goodfetch-cloud.toml");

    // Unignored symlink at package root MUST be refused.
    symlink(
        tmp.path().join("goodfetch-cloud.toml"),
        tmp.path().join("alias.toml"),
    )
    .expect("root symlink");
    let err = collect_directory_files(tmp.path()).expect_err("unignored symlink refused");
    assert!(matches!(err, WalkError::SymbolicLink { ref path } if path == "alias.toml"));
}

#[test]
fn config_paths_and_atomic_write_enforce_restrictive_permissions() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = ConfigPaths::from_dir(tmp.path().join("cfg"));
    let target = paths.vault_file();
    write_atomic(&target, b"ciphertext-v1", true).expect("atomic write 1");
    assert_eq!(std::fs::read(&target).expect("read 1"), b"ciphertext-v1");

    // Overwrite atomically
    write_atomic(&target, b"ciphertext-v2", true).expect("atomic write 2");
    assert_eq!(std::fs::read(&target).expect("read 2"), b"ciphertext-v2");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&target)
            .expect("meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }
}

#[test]
fn goodfetchignore_strips_utf8_bom_and_handles_invalid_utf8_safely() {
    // 1. UTF-8 BOM on line 1 must not break the first ignore rule
    let bom_ignore = "\u{feff}*.secret\nkeep.txt\n";
    let files = [
        DigestInputFile {
            path: ".goodfetchignore",
            bytes: bom_ignore.as_bytes(),
        },
        DigestInputFile {
            path: "a.secret",
            bytes: b"should-be-ignored",
        },
        DigestInputFile {
            path: "src/app.ts",
            bytes: b"export {};\n",
        },
    ];
    let digest = recipe_tree_digest(&files, true).expect("digest with BOM ignore");
    assert_eq!(digest.files, vec![".goodfetchignore", "src/app.ts"]);

    let tmp_bom = TempDir::new().expect("tempdir bom");
    std::fs::write(
        tmp_bom.path().join(".goodfetchignore"),
        bom_ignore.as_bytes(),
    )
    .expect("write");
    std::fs::write(tmp_bom.path().join("a.secret"), b"secret").expect("write");
    std::fs::write(tmp_bom.path().join("ok.txt"), b"ok").expect("write");
    let collected = collect_directory_files(tmp_bom.path()).expect("collect bom");
    let collected_paths: Vec<&str> = collected.iter().map(|f| f.path.as_str()).collect();
    assert_eq!(collected_paths, vec![".goodfetchignore", "ok.txt"]);

    // 2. Non-UTF-8 .goodfetchignore: select_recipe_package_files preserves valid UTF-8 lines,
    // while collect_directory_files fails closed with WalkError::InvalidUtf8.
    let mixed_ignore: &[u8] = b"*.secret\n\xff\xfeinvalid\n*.bak\n";
    let mixed_files = [
        DigestInputFile {
            path: ".goodfetchignore",
            bytes: mixed_ignore,
        },
        DigestInputFile {
            path: "hidden.secret",
            bytes: b"drop",
        },
        DigestInputFile {
            path: "temp.bak",
            bytes: b"drop",
        },
        DigestInputFile {
            path: "main.ts",
            bytes: b"keep",
        },
    ];
    let mixed_digest = recipe_tree_digest(&mixed_files, true).expect("mixed ignore");
    assert_eq!(mixed_digest.files, vec![".goodfetchignore", "main.ts"]);

    let tmp_invalid = TempDir::new().expect("tempdir invalid");
    std::fs::write(tmp_invalid.path().join(".goodfetchignore"), mixed_ignore).expect("write");
    std::fs::write(tmp_invalid.path().join("main.ts"), b"keep").expect("write");
    let err = collect_directory_files(tmp_invalid.path()).expect_err("non-utf8 ignore fails");
    assert!(
        matches!(err, WalkError::InvalidUtf8 { ref path } if path == ".goodfetchignore"),
        "expected InvalidUtf8 for .goodfetchignore, got {err:?}"
    );
}

#[test]
fn git_worktree_file_and_case_variant_git_dirs_are_always_ignored_and_archivable() {
    // In-memory selection excludes worktree `.git` file and uppercase `.GIT/` entries
    let files = [
        DigestInputFile {
            path: ".goodfetchignore",
            bytes: b"!.git\n!.GIT/config\n",
        },
        DigestInputFile {
            path: ".git",
            bytes: b"gitdir: /repo/.git/worktrees/wt\n",
        },
        DigestInputFile {
            path: ".GIT/config",
            bytes: b"[core]\n",
        },
        DigestInputFile {
            path: "goodfetch-cloud.toml",
            bytes: b"name = \"wt\"\n",
        },
    ];
    let digest = recipe_tree_digest(&files, true).expect("digest");
    assert_eq!(
        digest.files,
        vec![".goodfetchignore", "goodfetch-cloud.toml"]
    );

    // Disk walk on a git worktree (`.git` regular file + `.GIT` directory) excludes them cleanly
    // so `write_version_archive` succeeds without ForbiddenGitPath.
    let tmp = TempDir::new().expect("tempdir");
    std::fs::write(
        tmp.path().join(".git"),
        b"gitdir: /repo/.git/worktrees/wt\n",
    )
    .expect("write .git file");
    std::fs::write(tmp.path().join("goodfetch-cloud.toml"), b"name = \"wt\"\n")
        .expect("write manifest");
    std::fs::create_dir_all(tmp.path().join("sub/.GIT")).expect("mkdir sub/.GIT");
    std::fs::write(tmp.path().join("sub/.GIT/HEAD"), b"ref: refs/heads/main\n")
        .expect("write sub/.GIT/HEAD");

    let collected = collect_directory_files(tmp.path()).expect("collect worktree");
    let collected_paths: Vec<&str> = collected.iter().map(|f| f.path.as_str()).collect();
    assert_eq!(collected_paths, vec!["goodfetch-cloud.toml"]);

    let inputs: Vec<DigestInputFile<'_>> = collected
        .iter()
        .map(|f| DigestInputFile {
            path: f.path.as_str(),
            bytes: f.bytes.as_slice(),
        })
        .collect();
    let archive = goodfetch_core::archive::write_version_archive(
        &inputs,
        goodfetch_core::archive::MAX_COMPRESSED_ARCHIVE_BYTES,
    )
    .expect("archive collected worktree files without ForbiddenGitPath");
    assert!(!archive.is_empty());
}
