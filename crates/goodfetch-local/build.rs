#![forbid(unsafe_code)]

use std::env;
use std::error::Error;
use std::fs::{self, File};
use std::io::BufWriter;
use std::path::{Path, PathBuf};

use flate2::{Compression, GzBuilder};
use tar::{Builder, EntryType, Header};

const LANGUAGE_DIRS: [&str; 2] = ["python", "typescript"];
const FORBIDDEN_NAMES: [&str; 5] = [
    ".DS_Store",
    "node_modules",
    ".venv",
    "storage",
    "__pycache__",
];

fn main() -> Result<(), Box<dyn Error>> {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=starters");

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR")?);
    let starters_root = manifest_dir.join("starters");
    if !starters_root.is_dir() {
        return Err(format!(
            "missing starters mirror directory: {}",
            starters_root.display()
        )
        .into());
    }

    let mut files: Vec<(String, PathBuf)> = Vec::new();
    for lang in LANGUAGE_DIRS {
        let lang_dir = starters_root.join(lang);
        if !lang_dir.is_dir() {
            return Err(
                format!("missing starter language directory: {}", lang_dir.display()).into(),
            );
        }
        println!("cargo:rerun-if-changed=starters/{lang}");
        collect_starter_files(&lang_dir, lang, &mut files)?;
    }

    if files.is_empty() {
        return Err("no third-party starter files found under starters/".into());
    }

    files.sort_by(|left, right| left.0.as_bytes().cmp(right.0.as_bytes()));

    let out_dir = PathBuf::from(env::var("OUT_DIR")?);
    let archive_path = out_dir.join("starters.tar.gz");
    let out_file = File::create(&archive_path)?;
    // Use fixed mtime=0 and Unix OS byte (3) so the gzip header is byte-reproducible across OSes.
    let gz_writer = GzBuilder::new()
        .mtime(0)
        .operating_system(3)
        .write(BufWriter::new(out_file), Compression::best());
    let mut tar_builder = Builder::new(gz_writer);

    for (rel_posix, full_path) in &files {
        let bytes = fs::read(full_path)?;
        if bytes.contains(&b'\r') {
            return Err(format!(
                "starter file `{rel_posix}` contains CR (\\r); enforce LF line endings via .gitattributes"
            )
            .into());
        }

        let mut header = Header::new_gnu();
        header.set_entry_type(EntryType::Regular);
        header.set_size(bytes.len() as u64);
        header.set_mode(0o644);
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(0);
        header.set_cksum();

        tar_builder.append_data(&mut header, rel_posix, bytes.as_slice())?;
    }

    let gz_writer = tar_builder.into_inner()?;
    gz_writer.finish()?;

    Ok(())
}

fn collect_starter_files(
    dir: &Path,
    rel_prefix: &str,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<(), Box<dyn Error>> {
    let mut entries = Vec::new();
    for entry_res in fs::read_dir(dir)? {
        entries.push(entry_res?);
    }
    entries.sort_by_key(|entry| entry.file_name());

    for entry in entries {
        let os_name = entry.file_name();
        let Some(name) = os_name.to_str() else {
            return Err(format!(
                "non-UTF-8 path inside starters/: {}",
                entry.path().display()
            )
            .into());
        };
        if FORBIDDEN_NAMES.contains(&name) {
            return Err(
                format!("forbidden entry `{rel_prefix}/{name}` inside mirrored starters/").into(),
            );
        }

        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        let ft = meta.file_type();
        let rel = format!("{rel_prefix}/{name}");

        if ft.is_symlink() {
            return Err(format!("symbolic link `{rel}` is not allowed inside starters/").into());
        }
        if ft.is_dir() {
            println!("cargo:rerun-if-changed=starters/{rel}");
            collect_starter_files(&path, &rel, out)?;
        } else if ft.is_file() {
            println!("cargo:rerun-if-changed=starters/{rel}");
            out.push((rel, path));
        } else {
            return Err(format!("unsupported special file `{rel}` inside starters/").into());
        }
    }

    Ok(())
}
