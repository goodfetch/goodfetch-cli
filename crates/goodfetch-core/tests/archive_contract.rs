use goodfetch_core::archive::{
    ArchiveError, MAX_COMPRESSED_ARCHIVE_BYTES, MAX_UNPACKED_ARCHIVE_BYTES, extract_archive_to_dir,
    read_version_archive, write_version_archive,
};
use goodfetch_core::digest::DigestInputFile;
use tempfile::TempDir;

#[test]
fn deterministic_deflated_zip_round_trips_binary_and_nfc_paths_identically() {
    let png_bytes: [u8; 10] = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0xff];
    let files_a = [
        DigestInputFile {
            path: "src/main.ts",
            bytes: b"console.log('hi');\n",
        },
        DigestInputFile {
            path: "assets/logo.png",
            bytes: &png_bytes,
        },
        DigestInputFile {
            path: "cafe\u{0301}.md",
            bytes: b"bonjour\n",
        },
    ];
    let files_b = [
        DigestInputFile {
            path: "caf\u{00e9}.md",
            bytes: b"bonjour\n",
        },
        DigestInputFile {
            path: "src/main.ts",
            bytes: b"console.log('hi');\n",
        },
        DigestInputFile {
            path: "assets/logo.png",
            bytes: &png_bytes,
        },
    ];

    let zip_a = write_version_archive(&files_a, MAX_COMPRESSED_ARCHIVE_BYTES).expect("zip a");
    let zip_b = write_version_archive(&files_b, MAX_COMPRESSED_ARCHIVE_BYTES).expect("zip b");
    assert_eq!(
        zip_a, zip_b,
        "ZIP output must be byte-for-byte deterministic"
    );

    // Verify fixed header fields: local header method == 8 (DEFLATE), flags == 0x0800 (UTF-8),
    // DOS time == 0, DOS date == 1980-01-01 ((1 << 5) | 1 = 0x0021).
    assert_eq!(&zip_a[0..4], &[0x50, 0x4b, 0x03, 0x04]);
    assert_eq!(u16::from_le_bytes([zip_a[4], zip_a[5]]), 20);
    assert_eq!(u16::from_le_bytes([zip_a[6], zip_a[7]]), 0x0800);
    assert_eq!(u16::from_le_bytes([zip_a[8], zip_a[9]]), 8);
    assert_eq!(u16::from_le_bytes([zip_a[10], zip_a[11]]), 0);
    assert_eq!(u16::from_le_bytes([zip_a[12], zip_a[13]]), (1 << 5) | 1);

    let extracted = read_version_archive(
        &zip_a,
        MAX_COMPRESSED_ARCHIVE_BYTES,
        MAX_UNPACKED_ARCHIVE_BYTES,
    )
    .expect("read back");
    assert_eq!(extracted.len(), 3);
    assert_eq!(extracted[0].path, "assets/logo.png");
    assert_eq!(extracted[0].bytes, png_bytes);
    assert_eq!(extracted[1].path, "caf\u{00e9}.md");
    assert_eq!(extracted[2].path, "src/main.ts");

    let dest = TempDir::new().expect("dest");
    let paths = extract_archive_to_dir(
        &zip_a,
        dest.path(),
        MAX_COMPRESSED_ARCHIVE_BYTES,
        MAX_UNPACKED_ARCHIVE_BYTES,
    )
    .expect("extract to dir");
    assert_eq!(
        paths,
        vec!["assets/logo.png", "caf\u{00e9}.md", "src/main.ts"]
    );
    assert_eq!(
        std::fs::read(dest.path().join("assets/logo.png")).expect("read png"),
        png_bytes
    );
}

#[test]
fn pre_extract_rejects_traversal_absolute_symlinks_and_git_before_writing_anything() {
    fn raw_zip(entries: &[(&str, &[u8], u32)]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut meta = Vec::new();
        for &(name, data, external_attr) in entries {
            let offset = u32::try_from(out.len()).expect("offset");
            let crc = goodfetch_core::archive::crc32(data);
            let len = u32::try_from(data.len()).expect("len");
            let name_bytes = name.as_bytes();
            let name_len = u16::try_from(name_bytes.len()).expect("name len");

            out.extend_from_slice(&0x0403_4b50_u32.to_le_bytes());
            out.extend_from_slice(&10_u16.to_le_bytes());
            out.extend_from_slice(&0x0800_u16.to_le_bytes());
            out.extend_from_slice(&0_u16.to_le_bytes());
            out.extend_from_slice(&0_u16.to_le_bytes());
            out.extend_from_slice(&0x0021_u16.to_le_bytes());
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&name_len.to_le_bytes());
            out.extend_from_slice(&0_u16.to_le_bytes());
            out.extend_from_slice(name_bytes);
            out.extend_from_slice(data);

            meta.push((name_bytes, crc, len, external_attr, offset));
        }
        let cd_start = u32::try_from(out.len()).expect("cd start");
        for &(name_bytes, crc, len, external_attr, offset) in &meta {
            let name_len = u16::try_from(name_bytes.len()).expect("name len");
            out.extend_from_slice(&0x0201_4b50_u32.to_le_bytes());
            out.extend_from_slice(&((3_u16 << 8) | 20).to_le_bytes());
            out.extend_from_slice(&10_u16.to_le_bytes());
            out.extend_from_slice(&0x0800_u16.to_le_bytes());
            out.extend_from_slice(&0_u16.to_le_bytes());
            out.extend_from_slice(&0_u16.to_le_bytes());
            out.extend_from_slice(&0x0021_u16.to_le_bytes());
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&name_len.to_le_bytes());
            out.extend_from_slice(&0_u16.to_le_bytes());
            out.extend_from_slice(&0_u16.to_le_bytes());
            out.extend_from_slice(&0_u16.to_le_bytes());
            out.extend_from_slice(&0_u16.to_le_bytes());
            out.extend_from_slice(&external_attr.to_le_bytes());
            out.extend_from_slice(&offset.to_le_bytes());
            out.extend_from_slice(name_bytes);
        }
        let cd_size = u32::try_from(out.len()).expect("cd end") - cd_start;
        let count = u16::try_from(meta.len()).expect("count");
        out.extend_from_slice(&0x0605_4b50_u32.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_start.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out
    }

    let regular = 0o100_644_u32 << 16;
    let symlink = 0o120_777_u32 << 16;

    // Each adversarial archive contains a valid first file so we prove ZERO bytes are written
    // when a later entry is invalid.
    let cases = [
        (
            "traversal",
            raw_zip(&[("good.txt", b"ok", regular), ("../evil.txt", b"x", regular)]),
        ),
        (
            "absolute",
            raw_zip(&[("good.txt", b"ok", regular), ("/etc/passwd", b"x", regular)]),
        ),
        (
            "symlink",
            raw_zip(&[
                ("good.txt", b"ok", regular),
                ("link", b"/etc/hosts", symlink),
            ]),
        ),
        (
            "git",
            raw_zip(&[
                ("good.txt", b"ok", regular),
                (".git/config", b"[core]\n", regular),
            ]),
        ),
    ];

    for (label, bytes) in cases {
        let dest = TempDir::new().expect("dest");
        let err = extract_archive_to_dir(
            &bytes,
            dest.path(),
            MAX_COMPRESSED_ARCHIVE_BYTES,
            MAX_UNPACKED_ARCHIVE_BYTES,
        )
        .expect_err(&format!("case `{label}` must be rejected"));
        match label {
            "traversal" | "absolute" => assert!(matches!(err, ArchiveError::OutsideFolder { .. })),
            "symlink" => assert!(matches!(err, ArchiveError::SymbolicLink { .. })),
            "git" => assert!(matches!(err, ArchiveError::ForbiddenGitPath { .. })),
            _ => unreachable!(),
        }
        assert!(
            std::fs::read_dir(dest.path())
                .expect("readdir")
                .next()
                .is_none(),
            "case `{label}` must write zero files before validation succeeds"
        );
    }
}

#[cfg(unix)]
#[test]
fn extract_archive_to_dir_refuses_preexisting_symlinks_under_destination() {
    use std::os::unix::fs::symlink;

    let files = [
        DigestInputFile {
            path: "clean.txt",
            bytes: b"safe",
        },
        DigestInputFile {
            path: "sub/target.txt",
            bytes: b"payload",
        },
    ];
    let archive = write_version_archive(&files, MAX_COMPRESSED_ARCHIVE_BYTES).expect("zip");

    // 1. Pre-existing symlinked intermediate directory under dest must be refused
    let outside = TempDir::new().expect("outside");
    let dest_dir_link = TempDir::new().expect("dest dir link");
    symlink(outside.path(), dest_dir_link.path().join("sub")).expect("symlink dir");

    let err = extract_archive_to_dir(
        &archive,
        dest_dir_link.path(),
        MAX_COMPRESSED_ARCHIVE_BYTES,
        MAX_UNPACKED_ARCHIVE_BYTES,
    )
    .expect_err("symlinked intermediate dir must be refused");
    assert!(matches!(err, ArchiveError::SymbolicLink { .. }));
    assert!(
        !outside.path().join("target.txt").exists(),
        "must never write through symlinked dir outside destination"
    );
    assert!(
        !dest_dir_link.path().join("clean.txt").exists(),
        "must reject before writing earlier entries"
    );

    // 2. Pre-existing symlinked target file under dest must be refused
    let outside_file = outside.path().join("victim.txt");
    std::fs::write(&outside_file, b"untouched").expect("write victim");
    let dest_file_link = TempDir::new().expect("dest file link");
    std::fs::create_dir_all(dest_file_link.path().join("sub")).expect("mkdir sub");
    symlink(&outside_file, dest_file_link.path().join("sub/target.txt")).expect("symlink file");

    let err = extract_archive_to_dir(
        &archive,
        dest_file_link.path(),
        MAX_COMPRESSED_ARCHIVE_BYTES,
        MAX_UNPACKED_ARCHIVE_BYTES,
    )
    .expect_err("symlinked target file must be refused");
    assert!(matches!(err, ArchiveError::SymbolicLink { .. }));
    assert_eq!(
        std::fs::read(&outside_file).expect("read victim"),
        b"untouched"
    );
}
