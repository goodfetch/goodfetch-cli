use regex::Regex;

/// Validates that `pattern` is a non-empty linear-time regular expression in the RE2 / Rust
/// `regex` dialect (zero backreferences, lookahead, lookbehind, atomic groups, conditionals, or
/// possessive quantifiers) and compiles cleanly with Rust's `regex` engine.
pub fn check_re2_pattern(pattern: &str) -> Result<(), String> {
    if pattern.is_empty() {
        return Err("Regular expression cannot be empty.".to_owned());
    }

    let chars: Vec<char> = pattern.chars().collect();
    let mut in_class = false;
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        if ch == '\\' {
            let Some(&next) = chars.get(i + 1) else {
                return Err(
                    "Pattern is not a valid regular expression: trailing escape.".to_owned(),
                );
            };
            if !in_class {
                if ('1'..='9').contains(&next) {
                    return Err(format!(
                        "Numeric backreference \\{next} is not allowed in linear-time (RE2) regular expressions."
                    ));
                }
                if next == 'k' {
                    return Err(
                        "Named backreference \\k is not allowed in linear-time (RE2) regular expressions."
                            .to_owned(),
                    );
                }
                if next == 'g' {
                    return Err(
                        "Backreference \\g is not allowed in linear-time (RE2) regular expressions."
                            .to_owned(),
                    );
                }
            }
            i += 2;
            continue;
        }

        if in_class {
            if ch == ']' {
                in_class = false;
            }
            i += 1;
            continue;
        }

        if ch == '[' {
            in_class = true;
            i += 1;
            continue;
        }

        if ch == '(' && chars.get(i + 1) == Some(&'?') {
            let rest: String = chars[i + 2..].iter().take(3).collect();
            if rest.starts_with('=') {
                return Err(
                    "Lookahead (?=...) is not allowed in linear-time (RE2) regular expressions."
                        .to_owned(),
                );
            }
            if rest.starts_with('!') {
                return Err(
                    "Lookahead (?!...) is not allowed in linear-time (RE2) regular expressions."
                        .to_owned(),
                );
            }
            if rest.starts_with("<=") {
                return Err(
                    "Lookbehind (?<=...) is not allowed in linear-time (RE2) regular expressions."
                        .to_owned(),
                );
            }
            if rest.starts_with("<!") {
                return Err(
                    "Lookbehind (?<!...) is not allowed in linear-time (RE2) regular expressions."
                        .to_owned(),
                );
            }
            if rest.starts_with('>') {
                return Err(
                    "Atomic group (?>...) is not allowed in linear-time (RE2) regular expressions."
                        .to_owned(),
                );
            }
            if rest.starts_with('(') {
                return Err(
                    "Conditional (?(...) is not allowed in linear-time (RE2) regular expressions."
                        .to_owned(),
                );
            }
            if rest.starts_with("P=") {
                return Err(
                    "Named backreference (?P=...) is not allowed in linear-time (RE2) regular expressions."
                        .to_owned(),
                );
            }
            i += 2;
            continue;
        }

        if matches!(ch, '*' | '+' | '?') && chars.get(i + 1) == Some(&'+') {
            return Err(format!(
                "Possessive quantifier {ch}+ is not allowed in linear-time (RE2) regular expressions."
            ));
        }

        if ch == '{' {
            let mut j = i + 1;
            let mut has_digit = false;
            while j < chars.len() && chars[j].is_ascii_digit() {
                has_digit = true;
                j += 1;
            }
            if has_digit && j < chars.len() && chars[j] == ',' {
                j += 1;
                while j < chars.len() && chars[j].is_ascii_digit() {
                    j += 1;
                }
            }
            if has_digit && j < chars.len() && chars[j] == '}' {
                if chars.get(j + 1) == Some(&'+') {
                    let quant: String = chars[i..=j].iter().collect();
                    return Err(format!(
                        "Possessive quantifier {quant}+ is not allowed in linear-time (RE2) regular expressions."
                    ));
                }
                i = j + 1;
                continue;
            }
        }

        i += 1;
    }

    Regex::new(pattern)
        .map(|_| ())
        .map_err(|err| format!("Pattern is not a valid regular expression: {err}"))
}

/// Returns `true` when `pattern` is a valid linear-time (RE2 / Rust `regex`) expression.
pub fn is_re2_pattern(pattern: &str) -> bool {
    check_re2_pattern(pattern).is_ok()
}
