use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::path::Path;

use thiserror::Error;

use crate::digest::DigestInputFile;

/// The ignore file read for Recipe packages (`.gitignore` is completely ignored).
pub const RECIPE_IGNORE_FILE: &str = ".goodfetchignore";

/// Patterns a Recipe package always leaves out. No `!` negation rule in `.goodfetchignore`
/// may un-ignore any of these entries.
pub const ALWAYS_IGNORED: [&str; 10] = [
    ".git/",
    ".env",
    ".env.*",
    "node_modules/",
    ".venv/",
    "venv/",
    "__pycache__/",
    "target/",
    "dist/",
    "build/",
];

/// Owned file read from a local Recipe directory on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedPackageFile {
    pub path: String,
    pub bytes: Vec<u8>,
}

/// Errors returned while scanning a local directory for Recipe package files.
#[derive(Debug, Error)]
pub enum WalkError {
    #[error("failed to read `{path}`: {source}")]
    Io {
        path: String,
        #[source]
        source: io::Error,
    },
    #[error("symbolic link `{path}` is not allowed in a Recipe package")]
    SymbolicLink { path: String },
    #[error("special non-regular file `{path}` is not allowed in a Recipe package")]
    UnsupportedFileType { path: String },
    #[error("path `{path}` is not valid UTF-8")]
    InvalidUtf8 { path: String },
}

#[derive(Debug, Clone)]
struct IgnoreRule {
    negated: bool,
    dir_only: bool,
    anchored: bool,
    tokens: Vec<GlobToken>,
}

#[derive(Debug, Clone)]
struct CharClass {
    negate: bool,
    chars: HashSet<char>,
    ranges: Vec<(u32, u32)>,
}

#[derive(Debug, Clone)]
enum GlobToken {
    Literal(char),
    Question,
    Star,
    DirWildcard,
    TrailingWildcard,
    AnyAll,
    Class(CharClass),
}

fn trim_trailing_unescaped_spaces(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut end = bytes.len();
    while end > 0 && bytes[end - 1] == b' ' {
        let mut backslashes = 0usize;
        let mut i = end - 1;
        while i > 0 && bytes[i - 1] == b'\\' {
            backslashes += 1;
            i -= 1;
        }
        if backslashes % 2 == 1 {
            break;
        }
        end -= 1;
    }
    &line[..end]
}

fn parse_char_class(chars: &[char], start: usize) -> Option<(CharClass, usize)> {
    let mut i = start + 1;
    let mut negate = false;
    if let Some(&ch) = chars.get(i)
        && (ch == '!' || ch == '^')
    {
        negate = true;
        i += 1;
    }
    let mut set = HashSet::new();
    let mut ranges = Vec::new();
    let body_start = i;
    while i < chars.len() {
        if chars[i] == ']' && i > body_start {
            return Some((
                CharClass {
                    negate,
                    chars: set,
                    ranges,
                },
                i + 1,
            ));
        }
        let first = if chars[i] == '\\' && i + 1 < chars.len() {
            let escaped = chars[i + 1];
            i += 2;
            escaped
        } else {
            let c = chars[i];
            i += 1;
            c
        };
        if i + 1 < chars.len() && chars[i] == '-' && chars[i + 1] != ']' {
            i += 1;
            let last = if chars[i] == '\\' && i + 1 < chars.len() {
                let escaped = chars[i + 1];
                i += 2;
                escaped
            } else {
                let c = chars[i];
                i += 1;
                c
            };
            let lo = u32::from(first);
            let hi = u32::from(last);
            if lo <= hi {
                ranges.push((lo, hi));
            }
            continue;
        }
        set.insert(first);
    }
    None
}

fn compile_glob(pattern: &str) -> Vec<GlobToken> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut tokens = Vec::with_capacity(chars.len());
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        if ch == '\\' {
            if i + 1 < chars.len() {
                tokens.push(GlobToken::Literal(chars[i + 1]));
                i += 2;
            } else {
                tokens.push(GlobToken::Literal('\\'));
                i += 1;
            }
            continue;
        }
        if ch == '*'
            && chars.get(i + 1) == Some(&'*')
            && chars.get(i + 2) == Some(&'/')
            && (i == 0 || chars.get(i - 1) == Some(&'/'))
        {
            if !matches!(tokens.last(), Some(GlobToken::DirWildcard)) {
                tokens.push(GlobToken::DirWildcard);
            }
            i += 3;
            continue;
        }
        if ch == '/'
            && chars.get(i + 1) == Some(&'*')
            && chars.get(i + 2) == Some(&'*')
            && i + 3 == chars.len()
        {
            tokens.push(GlobToken::TrailingWildcard);
            i += 3;
            continue;
        }
        if ch == '*' && chars.get(i + 1) == Some(&'*') && i == 0 && chars.len() == 2 {
            tokens.push(GlobToken::AnyAll);
            i += 2;
            continue;
        }
        if ch == '*' {
            if !matches!(tokens.last(), Some(GlobToken::Star)) {
                tokens.push(GlobToken::Star);
            }
            i += 1;
            continue;
        }
        if ch == '?' {
            tokens.push(GlobToken::Question);
            i += 1;
            continue;
        }
        if ch == '[' {
            if let Some((class, next_idx)) = parse_char_class(&chars, i) {
                tokens.push(GlobToken::Class(class));
                i = next_idx;
                continue;
            }
            tokens.push(GlobToken::Literal('['));
            i += 1;
            continue;
        }
        tokens.push(GlobToken::Literal(ch));
        i += 1;
    }
    tokens
}

fn matches_char_class(matcher: &CharClass, ch: char) -> bool {
    if ch == '/' {
        return false;
    }
    let mut matched = matcher.chars.contains(&ch);
    if !matched && !matcher.ranges.is_empty() {
        let code = u32::from(ch);
        for &(lo, hi) in &matcher.ranges {
            if code >= lo && code <= hi {
                matched = true;
                break;
            }
        }
    }
    if matcher.negate { !matched } else { matched }
}

/// Forward NFA glob matcher running in strict `O(tokens.len() * target_chars.len())` time,
/// preventing backtracking ReDoS on untrusted `.goodfetchignore` rules.
fn match_glob(tokens: &[GlobToken], target: &str) -> bool {
    let target_chars: Vec<char> = target.chars().collect();
    let n = target_chars.len();
    let mut current = vec![false; n + 1];
    let mut next = vec![false; n + 1];
    current[0] = true;

    for token in tokens {
        next.fill(false);
        let mut any = false;
        match token {
            GlobToken::Literal(expected) => {
                for j in 0..n {
                    if current[j] && target_chars[j] == *expected {
                        next[j + 1] = true;
                        any = true;
                    }
                }
            }
            GlobToken::Question => {
                for j in 0..n {
                    if current[j] && target_chars[j] != '/' {
                        next[j + 1] = true;
                        any = true;
                    }
                }
            }
            GlobToken::Class(matcher) => {
                for j in 0..n {
                    if current[j] && matches_char_class(matcher, target_chars[j]) {
                        next[j + 1] = true;
                        any = true;
                    }
                }
            }
            GlobToken::Star => {
                let mut active = false;
                for j in 0..=n {
                    if current[j] {
                        active = true;
                    }
                    if active {
                        next[j] = true;
                        any = true;
                    }
                    if j < n && target_chars[j] == '/' {
                        active = false;
                    }
                }
            }
            GlobToken::DirWildcard => {
                let mut earliest: Option<usize> = None;
                for j in 0..=n {
                    if current[j] {
                        next[j] = true;
                        any = true;
                        if earliest.is_none() {
                            earliest = Some(j);
                        }
                    }
                    if let Some(first) = earliest
                        && j >= first + 2
                        && target_chars[j - 1] == '/'
                    {
                        next[j] = true;
                        any = true;
                    }
                }
            }
            GlobToken::TrailingWildcard => {
                if n >= 2 {
                    for j in 0..(n - 1) {
                        if current[j] && target_chars[j] == '/' {
                            next[n] = true;
                            any = true;
                            break;
                        }
                    }
                }
            }
            GlobToken::AnyAll => {
                let mut active = false;
                for j in 0..=n {
                    if current[j] {
                        active = true;
                    }
                    if active {
                        next[j] = true;
                        any = true;
                    }
                }
            }
        }
        if !any {
            return false;
        }
        std::mem::swap(&mut current, &mut next);
    }

    current[n]
}

fn parse_ignore_line(raw_line: &str) -> Option<IgnoreRule> {
    let without_cr = raw_line.strip_suffix('\r').unwrap_or(raw_line);
    let line = trim_trailing_unescaped_spaces(without_cr);
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let (negated, mut pattern) = match line.strip_prefix('!') {
        Some(rest) => (true, rest),
        None => (false, line),
    };
    if pattern.is_empty() {
        return None;
    }
    let (dir_only, stripped) = match pattern.strip_suffix('/') {
        Some(rest) => (true, rest),
        None => (false, pattern),
    };
    pattern = stripped;
    if pattern.is_empty() {
        return None;
    }
    let anchored = pattern.contains('/');
    if let Some(rest) = pattern.strip_prefix('/') {
        pattern = rest;
    }
    if pattern.is_empty() {
        return None;
    }
    Some(IgnoreRule {
        negated,
        dir_only,
        anchored,
        tokens: compile_glob(pattern),
    })
}

fn parse_ignore_text(text: &str) -> Vec<IgnoreRule> {
    text.split('\n').filter_map(parse_ignore_line).collect()
}

fn always_ignored_rules() -> Vec<IgnoreRule> {
    ALWAYS_IGNORED
        .iter()
        .filter_map(|line| parse_ignore_line(line))
        .collect()
}

fn basename_of(path: &str) -> &str {
    path.rsplit_once('/').map_or(path, |(_, base)| base)
}

fn rule_matches(rule: &IgnoreRule, rel_path: &str, is_dir: bool) -> bool {
    if rule.dir_only && !is_dir {
        return false;
    }
    let target = if rule.anchored {
        rel_path
    } else {
        basename_of(rel_path)
    };
    match_glob(&rule.tokens, target)
}

fn matches_always_ignored(rules: &[IgnoreRule], path: &str, is_dir: bool) -> bool {
    rules.iter().any(|rule| rule_matches(rule, path, is_dir))
}

fn ancestor_dirs_of(path: &str) -> Vec<&str> {
    path.match_indices('/')
        .filter_map(|(idx, _)| if idx > 0 { Some(&path[..idx]) } else { None })
        .collect()
}

fn relative_to_dir<'a>(path: &'a str, base_dir: &str) -> &'a str {
    if base_dir.is_empty() {
        path
    } else {
        &path[base_dir.len() + 1..]
    }
}

fn is_basic_package_path(path: &str) -> bool {
    if path.is_empty()
        || path.starts_with('/')
        || path.contains('\\')
        || path.contains(':')
        || path.contains('\0')
    {
        return false;
    }
    path.split('/')
        .all(|part| !part.is_empty() && part != "." && part != "..")
}

fn evaluate_rules_owned(
    path: &str,
    is_dir: bool,
    rule_dirs: &[&str],
    rules_by_dir: &HashMap<String, Vec<IgnoreRule>>,
) -> bool {
    let mut ignored = false;
    for &base_dir in rule_dirs {
        let Some(rules) = rules_by_dir.get(base_dir) else {
            continue;
        };
        let rel = relative_to_dir(path, base_dir);
        for rule in rules {
            if rule_matches(rule, rel, is_dir) {
                ignored = !rule.negated;
            }
        }
    }
    ignored
}

fn evaluate_rules(
    path: &str,
    is_dir: bool,
    rule_dirs: &[&str],
    rules_by_dir: &HashMap<&str, Vec<IgnoreRule>>,
) -> bool {
    let mut ignored = false;
    for &base_dir in rule_dirs {
        let Some(rules) = rules_by_dir.get(base_dir) else {
            continue;
        };
        let rel = relative_to_dir(path, base_dir);
        for rule in rules {
            if rule_matches(rule, rel, is_dir) {
                ignored = !rule.negated;
            }
        }
    }
    ignored
}

fn is_dir_ignored(
    dir: &str,
    always_rules: &[IgnoreRule],
    rules_by_dir: &HashMap<&str, Vec<IgnoreRule>>,
    cache: &mut HashMap<String, bool>,
) -> bool {
    if let Some(&cached) = cache.get(dir) {
        return cached;
    }
    let ancestors = ancestor_dirs_of(dir);
    for &ancestor in &ancestors {
        if is_dir_ignored(ancestor, always_rules, rules_by_dir, cache) {
            cache.insert(dir.to_owned(), true);
            return true;
        }
    }
    if matches_always_ignored(always_rules, dir, true) {
        cache.insert(dir.to_owned(), true);
        return true;
    }
    let mut rule_dirs = Vec::with_capacity(ancestors.len() + 1);
    rule_dirs.push("");
    rule_dirs.extend(ancestors.iter().copied());
    let ignored = evaluate_rules(dir, true, &rule_dirs, rules_by_dir);
    cache.insert(dir.to_owned(), ignored);
    ignored
}

/// Selects the files belonging to a Recipe package under Goodfetch's exact ignore rules:
/// - `ALWAYS_IGNORED` applies unconditionally (no `!` negation in `.goodfetchignore` can override it).
/// - `.goodfetchignore` files apply gitignore syntax from package root downward (nested supported).
/// - `.gitignore` is completely ignored.
///
/// Non-portable paths that are not excluded remain in the returned list so Recipe digest
/// validation refuses them naming the exact path.
pub fn select_recipe_package_files<'a>(files: &[DigestInputFile<'a>]) -> Vec<DigestInputFile<'a>> {
    let always_rules = always_ignored_rules();
    let mut ignore_rules_by_dir: HashMap<&str, Vec<IgnoreRule>> = HashMap::new();

    for entry in files {
        if entry.path == RECIPE_IGNORE_FILE {
            if let Ok(text) = std::str::from_utf8(entry.bytes) {
                ignore_rules_by_dir.insert("", parse_ignore_text(text));
            }
            continue;
        }
        if let Some(prefix) = entry.path.strip_suffix(&format!("/{RECIPE_IGNORE_FILE}"))
            && is_basic_package_path(entry.path)
            && let Ok(text) = std::str::from_utf8(entry.bytes)
        {
            ignore_rules_by_dir.insert(prefix, parse_ignore_text(text));
        }
    }

    let mut ignored_dir_cache: HashMap<String, bool> = HashMap::new();
    let mut selected = Vec::with_capacity(files.len());
    for &entry in files {
        if entry.path.is_empty() || entry.path.starts_with('/') {
            selected.push(entry);
            continue;
        }
        let ancestors = ancestor_dirs_of(entry.path);
        if ancestors.iter().any(|dir| {
            is_dir_ignored(
                dir,
                &always_rules,
                &ignore_rules_by_dir,
                &mut ignored_dir_cache,
            )
        }) {
            continue;
        }
        if matches_always_ignored(&always_rules, entry.path, false) {
            continue;
        }
        let mut rule_dirs = Vec::with_capacity(ancestors.len() + 1);
        rule_dirs.push("");
        rule_dirs.extend(ancestors.iter().copied());
        if evaluate_rules(entry.path, false, &rule_dirs, &ignore_rules_by_dir) {
            continue;
        }
        selected.push(entry);
    }
    selected
}

/// Returns `true` if any selected package file resides under `storage/` (i.e. `storage/` exists
/// and is NOT excluded by `.goodfetchignore`).
pub fn has_unignored_storage(files: &[DigestInputFile<'_>]) -> bool {
    let selected = select_recipe_package_files(files);
    selected
        .iter()
        .any(|file| file.path == "storage" || file.path.starts_with("storage/"))
}

/// Returns `true` if `path` refers to `.git` or any entry inside `.git/` (case-insensitively).
pub fn is_git_metadata_path(path: &str) -> bool {
    path.split('/')
        .any(|segment| segment.eq_ignore_ascii_case(".git"))
}

/// Walks a local directory on disk applying `ALWAYS_IGNORED` and `.goodfetchignore` rules
/// (ignoring `.gitignore`) and refusing any non-ignored symbolic links or special files.
/// Ignored directories (such as `node_modules/` and `.git/`) are skipped before descending so
/// symlinks inside ignored trees do not cause spurious refusals.
pub fn collect_directory_files(root: &Path) -> Result<Vec<OwnedPackageFile>, WalkError> {
    let always_rules = always_ignored_rules();
    let mut rules_by_dir: HashMap<String, Vec<IgnoreRule>> = HashMap::new();
    let mut out = Vec::new();
    walk_dir_recursive(root, "", &always_rules, &mut rules_by_dir, &mut out)?;
    out.sort_by(|left, right| left.path.as_bytes().cmp(right.path.as_bytes()));
    Ok(out)
}

fn walk_dir_recursive(
    dir_on_disk: &Path,
    rel_dir: &str,
    always_rules: &[IgnoreRule],
    rules_by_dir: &mut HashMap<String, Vec<IgnoreRule>>,
    out: &mut Vec<OwnedPackageFile>,
) -> Result<(), WalkError> {
    let ignore_file_path = dir_on_disk.join(RECIPE_IGNORE_FILE);
    if let Ok(meta) = fs::symlink_metadata(&ignore_file_path)
        && meta.file_type().is_file()
    {
        let raw = fs::read(&ignore_file_path).map_err(|source| WalkError::Io {
            path: join_rel(rel_dir, RECIPE_IGNORE_FILE),
            source,
        })?;
        if let Ok(text) = std::str::from_utf8(&raw) {
            rules_by_dir.insert(rel_dir.to_owned(), parse_ignore_text(text));
        }
    }

    let read_dir = fs::read_dir(dir_on_disk).map_err(|source| WalkError::Io {
        path: if rel_dir.is_empty() {
            ".".to_owned()
        } else {
            rel_dir.to_owned()
        },
        source,
    })?;

    let mut entries = Vec::new();
    for item in read_dir {
        let entry = item.map_err(|source| WalkError::Io {
            path: rel_dir.to_owned(),
            source,
        })?;
        entries.push(entry);
    }
    entries.sort_by_key(|entry| entry.file_name());

    let mut rule_dirs_owned: Vec<String> = Vec::new();
    rule_dirs_owned.push(String::new());
    if !rel_dir.is_empty() {
        for ancestor in ancestor_dirs_of(rel_dir) {
            rule_dirs_owned.push(ancestor.to_owned());
        }
        rule_dirs_owned.push(rel_dir.to_owned());
    }
    let rule_dirs: Vec<&str> = rule_dirs_owned.iter().map(String::as_str).collect();

    for entry in entries {
        let os_name = entry.file_name();
        let Some(name) = os_name.to_str() else {
            return Err(WalkError::InvalidUtf8 {
                path: entry.path().to_string_lossy().into_owned(),
            });
        };
        let rel_path = join_rel(rel_dir, name);
        let full_path = entry.path();
        let meta = fs::symlink_metadata(&full_path).map_err(|source| WalkError::Io {
            path: rel_path.clone(),
            source,
        })?;
        let file_type = meta.file_type();

        if file_type.is_dir() {
            if matches_always_ignored(always_rules, &rel_path, true)
                || evaluate_rules_owned(&rel_path, true, &rule_dirs, rules_by_dir)
            {
                continue;
            }
            walk_dir_recursive(&full_path, &rel_path, always_rules, rules_by_dir, out)?;
        } else if file_type.is_symlink() {
            // Check both file and dir forms so symlinks inside/matching ignored patterns
            // (e.g. an ignored `.env` symlink) don't block packages while any unignored symlink fails.
            let ignored = matches_always_ignored(always_rules, &rel_path, false)
                || matches_always_ignored(always_rules, &rel_path, true)
                || evaluate_rules_owned(&rel_path, false, &rule_dirs, rules_by_dir)
                || evaluate_rules_owned(&rel_path, true, &rule_dirs, rules_by_dir);
            if ignored {
                continue;
            }
            return Err(WalkError::SymbolicLink { path: rel_path });
        } else if file_type.is_file() {
            if matches_always_ignored(always_rules, &rel_path, false)
                || evaluate_rules_owned(&rel_path, false, &rule_dirs, rules_by_dir)
            {
                continue;
            }
            let bytes = fs::read(&full_path).map_err(|source| WalkError::Io {
                path: rel_path.clone(),
                source,
            })?;
            out.push(OwnedPackageFile {
                path: rel_path,
                bytes,
            });
        } else {
            return Err(WalkError::UnsupportedFileType { path: rel_path });
        }
    }

    Ok(())
}

fn join_rel(rel_dir: &str, name: &str) -> String {
    if rel_dir.is_empty() {
        name.to_owned()
    } else {
        format!("{rel_dir}/{name}")
    }
}
