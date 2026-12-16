use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use goodfetch_core::paths::{validate_portable_path, write_atomic};
use url::Url;

/// Maximum UTF-8 byte length of a single storage identifier (dataset, KVS, queue, or record key).
pub const MAX_STORAGE_SEGMENT_BYTES: usize = 128;

/// Crawlee metadata filename excluded from emitted dataset row evaluation and listing.
pub const CRAWLEE_METADATA_FILE: &str = "__metadata__.json";

/// Validates one single-segment storage identifier (dataset ID, KVS ID, queue ID, or record key).
///
/// Delegates cross-OS portability, Windows reserved device names, drive/stream colons, trailing
/// dots/spaces, traversal, and control-character checks to `goodfetch_core::paths::validate_portable_path`,
/// while enforcing single-segment form, `<= 128` bytes, and rejecting URL metacharacters `?`, `#`, `%`.
pub fn validate_storage_segment(seg: &str) -> Result<String, String> {
    if seg.is_empty() || seg.len() > MAX_STORAGE_SEGMENT_BYTES {
        return Err(format!(
            "storage identifier `{seg}` must be 1..={MAX_STORAGE_SEGMENT_BYTES} bytes"
        ));
    }
    if seg.contains('/') {
        return Err(format!(
            "storage identifier `{seg}` must be a single path segment"
        ));
    }
    if seg.contains(['?', '#', '%']) {
        return Err(format!(
            "storage identifier `{seg}` must not contain `?`, `#`, or `%`"
        ));
    }
    let normalized = validate_portable_path(seg).map_err(|err| err.to_string())?;
    if normalized.len() > MAX_STORAGE_SEGMENT_BYTES || normalized.contains('/') {
        return Err(format!(
            "storage identifier `{seg}` exceeds portable segment limits"
        ));
    }
    Ok(normalized)
}

/// Builds a percent-encoded HTTP URL for a `--cloud-sim` endpoint by appending `segments` via
/// `Url::path_segments_mut()`.
pub fn build_sim_url(base_url: &str, segments: &[&str]) -> Result<Url, String> {
    let mut url = Url::parse(base_url)
        .map_err(|err| format!("invalid --cloud-sim base URL `{base_url}`: {err}"))?;
    {
        let mut path_segments = url
            .path_segments_mut()
            .map_err(|()| format!("--cloud-sim base URL `{base_url}` cannot be a base"))?;
        path_segments.pop_if_empty();
        for seg in segments {
            path_segments.push(seg);
        }
    }
    Ok(url)
}

/// Computes the next sequential 1-based dataset item index (`000000001.json`, ...) in `ds_dir`.
pub fn next_dataset_sequence(ds_dir: &Path) -> u64 {
    let Ok(entries) = fs::read_dir(ds_dir) else {
        return 1;
    };
    let mut max_seq = 0u64;
    for entry in entries.flatten() {
        let name = entry.file_name();
        if let Some(stem) = name.to_str().and_then(|s| s.strip_suffix(".json"))
            && let Ok(n) = stem.parse::<u64>()
        {
            max_seq = max_seq.max(n);
        }
    }
    max_seq + 1
}

/// Locates an existing Key-Value Store record file for `key` (checking `key` and `key.json`).
pub fn resolve_kvs_read_path(store_dir: &Path, key: &str) -> Option<PathBuf> {
    let direct = store_dir.join(key);
    if is_regular_file_no_follow(&direct) {
        return Some(direct);
    }
    if !key.contains('.') {
        let with_json = store_dir.join(format!("{key}.json"));
        if is_regular_file_no_follow(&with_json) {
            return Some(with_json);
        }
    }
    None
}

/// Writes a Key-Value Store record atomically (`key.json` for extensionless JSON keys, `key`
/// otherwise) and removes any alternate `key` / `key.json` sibling so stale siblings never shadow
/// newer writes.
pub fn write_kvs_record(
    store_dir: &Path,
    key: &str,
    bytes: &[u8],
    is_json: bool,
) -> io::Result<PathBuf> {
    fs::create_dir_all(store_dir)?;
    let (target, alternate) = if !key.contains('.') {
        if is_json {
            (
                store_dir.join(format!("{key}.json")),
                Some(store_dir.join(key)),
            )
        } else {
            (
                store_dir.join(key),
                Some(store_dir.join(format!("{key}.json"))),
            )
        }
    } else {
        (store_dir.join(key), None)
    };

    write_atomic(&target, bytes, false)?;

    if let Some(alt) = alternate {
        remove_file_if_exists(&alt)?;
    }

    Ok(target)
}

/// Removes both `key` and (when `key` has no extension) `key.json` from `store_dir`.
pub fn delete_kvs_record(store_dir: &Path, key: &str) -> io::Result<()> {
    remove_file_if_exists(&store_dir.join(key))?;
    if !key.contains('.') {
        remove_file_if_exists(&store_dir.join(format!("{key}.json")))?;
    }
    Ok(())
}

/// Clears `./storage/datasets`, `./storage/request_queues`, and non-input KVS entries when
/// `purge` is true while strictly preserving `./storage/key_value_stores/default/INPUT.json`
/// and never descending into symbolic links.
pub fn prepare_storage(storage_dir: &Path, purge: bool) -> io::Result<()> {
    let datasets_dir = storage_dir.join("datasets");
    let queues_dir = storage_dir.join("request_queues");
    let kvs_dir = storage_dir.join("key_value_stores");

    if purge {
        remove_entry_no_follow(&datasets_dir)?;
        remove_entry_no_follow(&queues_dir)?;
        purge_kvs_preserving_input(&kvs_dir)?;
    }

    fs::create_dir_all(datasets_dir.join("default"))?;
    fs::create_dir_all(queues_dir.join("default"))?;
    fs::create_dir_all(kvs_dir.join("default"))?;
    Ok(())
}

fn purge_kvs_preserving_input(kvs_dir: &Path) -> io::Result<()> {
    let meta = match fs::symlink_metadata(kvs_dir) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err),
    };
    if meta.file_type().is_symlink() {
        return remove_symlink(kvs_dir);
    }
    if !meta.file_type().is_dir() {
        return fs::remove_file(kvs_dir);
    }

    for store_entry in fs::read_dir(kvs_dir)? {
        let store_entry = store_entry?;
        let store_path = store_entry.path();
        let store_name = store_entry.file_name();
        let file_type = store_entry.file_type()?;

        if file_type.is_symlink() {
            remove_symlink(&store_path)?;
        } else if store_name == "default" && file_type.is_dir() {
            for item in fs::read_dir(&store_path)? {
                let item = item?;
                let item_path = item.path();
                let item_type = item.file_type()?;
                if item.file_name() == "INPUT.json" && !item_type.is_symlink() {
                    continue;
                }
                if item_type.is_symlink() {
                    remove_symlink(&item_path)?;
                } else if item_type.is_dir() {
                    fs::remove_dir_all(&item_path)?;
                } else {
                    fs::remove_file(&item_path)?;
                }
            }
        } else if file_type.is_dir() {
            fs::remove_dir_all(&store_path)?;
        } else {
            fs::remove_file(&store_path)?;
        }
    }
    Ok(())
}

fn remove_entry_no_follow(path: &Path) -> io::Result<()> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err),
    };
    let ft = meta.file_type();
    if ft.is_symlink() {
        remove_symlink(path)
    } else if ft.is_dir() {
        fs::remove_dir_all(path)
    } else {
        fs::remove_file(path)
    }
}

fn remove_symlink(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        #[cfg(windows)]
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => fs::remove_dir(path),
        Err(err) => Err(err),
    }
}

fn remove_file_if_exists(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                remove_symlink(path)
            } else if meta.file_type().is_dir() {
                Ok(())
            } else {
                fs::remove_file(path)
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

fn is_regular_file_no_follow(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_file())
}
