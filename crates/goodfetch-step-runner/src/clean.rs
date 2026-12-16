use goodfetch_step_format::{
    CleanStep, DateOrder, DecimalMark, FieldSeveral, FieldTake, FieldType, TakePer,
};
use regex::Regex;
use serde_json::{Number, Value};

use crate::error::StepRunnerError;

/// Pre-compiled cleaning step (compiled ONCE before run start; 0 compiles per row).
#[derive(Debug, Clone)]
pub enum CompiledCleanStep {
    Trim,
    CollapseSpaces,
    Replace { find: String, with: String },
    KeepMatch { regex: Regex },
    Number { decimal: DecimalMark },
    Date { order: DateOrder },
}

/// Compiles a slice of `CleanStep` into `CompiledCleanStep` once before execution, returning the
/// compiled steps and the count of regexes compiled.
pub fn compile_clean_steps(
    steps: &[CleanStep],
) -> Result<(Vec<CompiledCleanStep>, u64), StepRunnerError> {
    let mut out = Vec::with_capacity(steps.len());
    let mut regex_compiles = 0u64;
    for step in steps {
        match step {
            CleanStep::Trim {} => out.push(CompiledCleanStep::Trim),
            CleanStep::CollapseSpaces {} => out.push(CompiledCleanStep::CollapseSpaces),
            CleanStep::Replace { find, with } => out.push(CompiledCleanStep::Replace {
                find: find.clone(),
                with: with.clone(),
            }),
            CleanStep::KeepMatch { pattern } => {
                let re = crate::compile::compile_regex(pattern)?;
                regex_compiles += 1;
                out.push(CompiledCleanStep::KeepMatch { regex: re });
            }
            CleanStep::Number { decimal } => {
                out.push(CompiledCleanStep::Number { decimal: *decimal });
            }
            CleanStep::Date { order } => out.push(CompiledCleanStep::Date { order: *order }),
        }
    }
    Ok((out, regex_compiles))
}

/// Applies pre-compiled deterministic `clean` transforms to a raw text value and converts to the
/// target `FieldType` with zero regex compilations.
pub fn apply_clean_pipeline(
    steps: &[CompiledCleanStep],
    raw: &str,
    field_type: FieldType,
) -> Option<Value> {
    let mut current = raw.to_owned();
    let mut parsed_number: Option<f64> = None;

    for step in steps {
        match step {
            CompiledCleanStep::Trim => {
                current = current.trim().to_owned();
            }
            CompiledCleanStep::CollapseSpaces => {
                current = collapse_spaces(&current);
            }
            CompiledCleanStep::Replace { find, with } => {
                current = current.replace(find.as_str(), with.as_str());
            }
            CompiledCleanStep::KeepMatch { regex } => {
                let caps = regex.captures(&current)?;
                let chosen = caps
                    .get(1)
                    .or_else(|| caps.get(0))
                    .map(|m| m.as_str().to_owned())?;
                current = chosen;
            }
            CompiledCleanStep::Number { decimal } => {
                let n = parse_decimal_number(&current, *decimal)?;
                parsed_number = Some(n);
                current = format_clean_number(n);
            }
            CompiledCleanStep::Date { order } => {
                current = parse_date_to_iso(&current, *order)?;
            }
        }
    }

    match field_type {
        FieldType::Text | FieldType::Date | FieldType::Url => Some(Value::String(current)),
        FieldType::Number => {
            let n = parsed_number.or_else(|| parse_decimal_number(&current, DecimalMark::Dot))?;
            if !n.is_finite() {
                return None;
            }
            Number::from_f64(n).map(Value::Number)
        }
        FieldType::Integer => {
            let n = parsed_number.or_else(|| parse_decimal_number(&current, DecimalMark::Dot))?;
            if !n.is_finite() || n.fract() != 0.0 {
                return None;
            }
            // Note: `i64::MAX as f64` rounds up to 2^63, so strictly `< (i64::MAX as f64)` avoids
            // saturating 9223372036854775808 to `i64::MAX`.
            if n < (i64::MIN as f64) || n >= (i64::MAX as f64) {
                return None;
            }
            Some(Value::Number(Number::from(n as i64)))
        }
    }
}

fn collapse_spaces(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut in_ws = false;
    for ch in input.trim().chars() {
        if ch.is_whitespace() {
            if !in_ws {
                out.push(' ');
                in_ws = true;
            }
        } else {
            out.push(ch);
            in_ws = false;
        }
    }
    out
}

/// Parses the first contiguous human-formatted numeric token using `decimal` as its decimal
/// separator, ignoring leading currency/label text and stopping at trailing non-numeric text
/// so distinct numbers in one string are never concatenated.
pub fn parse_decimal_number(input: &str, decimal: DecimalMark) -> Option<f64> {
    let (dec_char, group_char) = match decimal {
        DecimalMark::Dot => ('.', ','),
        DecimalMark::Comma => (',', '.'),
    };
    let chars: Vec<char> = input.trim().chars().collect();
    if chars.is_empty() {
        return None;
    }

    // Locate start of the first numeric token, preserving an immediately preceding sign
    // (allowing optional currency/whitespace between sign and first digit, e.g. "-$12.50").
    let mut start = 0usize;
    let mut negative = false;
    let mut pending_sign: Option<bool> = None;
    while start < chars.len() {
        let ch = chars[start];
        if ch.is_ascii_digit()
            || (ch == dec_char && chars.get(start + 1).is_some_and(char::is_ascii_digit))
        {
            if let Some(is_neg) = pending_sign {
                negative = is_neg;
            }
            break;
        }
        if ch == '-' {
            pending_sign = Some(true);
        } else if ch == '+' {
            pending_sign = Some(false);
        } else if !ch.is_whitespace() && !is_currency_symbol(ch) {
            pending_sign = None;
        }
        start += 1;
    }

    if start >= chars.len() {
        return None;
    }

    let mut normalized = String::with_capacity(chars.len() - start + 1);
    if negative {
        normalized.push('-');
    }
    let mut seen_digit = false;
    let mut seen_decimal = false;
    let mut i = start;

    while i < chars.len() {
        let ch = chars[i];
        if ch.is_ascii_digit() {
            normalized.push(ch);
            seen_digit = true;
            i += 1;
        } else if ch == dec_char && !seen_decimal {
            // Only treat as decimal separator if followed by a digit (or preceded by digit with trailing).
            if chars.get(i + 1).is_some_and(char::is_ascii_digit) {
                normalized.push('.');
                seen_decimal = true;
                i += 1;
            } else {
                break;
            }
        } else if (ch == group_char || ch == '\u{00A0}' || ch == '\u{202F}' || ch == '_')
            && seen_digit
            && !seen_decimal
            && chars.get(i + 1).is_some_and(char::is_ascii_digit)
        {
            // Skip thousands separator between digit groups.
            i += 1;
        } else {
            break;
        }
    }

    if !seen_digit {
        return None;
    }
    normalized.parse::<f64>().ok().filter(|n| n.is_finite())
}

fn is_currency_symbol(ch: char) -> bool {
    matches!(ch, '$' | '€' | '£' | '¥' | '₹' | '₩')
}

fn format_clean_number(n: f64) -> String {
    if n.fract() == 0.0 && n >= (i64::MIN as f64) && n < (i64::MAX as f64) {
        (n as i64).to_string()
    } else {
        n.to_string()
    }
}

/// Parses a numeric date string (`DD/MM/YYYY`, `MM/DD/YYYY`, `YYYY-MM-DD`, etc.) according to
/// `order` into an ISO-8601 `YYYY-MM-DD` date string.
pub fn parse_date_to_iso(input: &str, order: DateOrder) -> Option<String> {
    let trimmed = input.trim();
    // Extract contiguous ASCII digit runs (ignoring surrounding punctuation or timestamps).
    let mut parts: Vec<u32> = Vec::with_capacity(3);
    let mut cur: Option<u32> = None;
    for ch in trimmed.chars() {
        if let Some(d) = ch.to_digit(10) {
            cur = Some(cur.unwrap_or(0).saturating_mul(10).saturating_add(d));
        } else if let Some(val) = cur.take() {
            parts.push(val);
            if parts.len() == 3 {
                break;
            }
        }
    }
    if let Some(val) = cur
        && parts.len() < 3
    {
        parts.push(val);
    }
    if parts.len() < 3 {
        return None;
    }

    let (year_raw, month_raw, day_raw) = match order {
        DateOrder::DayFirst => (parts[2], parts[1], parts[0]),
        DateOrder::MonthFirst => (parts[2], parts[0], parts[1]),
        DateOrder::YearFirst => (parts[0], parts[1], parts[2]),
    };

    let year = if year_raw < 100 {
        2000 + year_raw as i32
    } else {
        i32::try_from(year_raw).ok()?
    };
    let month_u8 = u8::try_from(month_raw).ok()?;
    let day_u8 = u8::try_from(day_raw).ok()?;
    let month = time::Month::try_from(month_u8).ok()?;
    let date = time::Date::from_calendar_date(year, month, day_u8).ok()?;
    Some(format!(
        "{:04}-{:02}-{:02}",
        date.year(),
        month_u8,
        date.day()
    ))
}

/// Applies `take` post-filtering over a list of matched values from `page.read`.
pub fn apply_field_take(
    values: Vec<Value>,
    take: Option<&FieldTake>,
    total_taken_so_far: &mut usize,
) -> Vec<Value> {
    let Some(rule) = take else {
        *total_taken_so_far = total_taken_so_far.saturating_add(values.len());
        return values;
    };
    let kept = match rule {
        FieldTake::All {} => values,
        FieldTake::First { n, per } => {
            let limit = usize::try_from(*n).unwrap_or(usize::MAX);
            match per {
                TakePer::Page => values.into_iter().take(limit).collect(),
                TakePer::Total => {
                    let remaining = limit.saturating_sub(*total_taken_so_far);
                    values.into_iter().take(remaining).collect()
                }
            }
        }
        FieldTake::Nth { n } => {
            let idx = usize::try_from(n.saturating_sub(1)).unwrap_or(usize::MAX);
            values.into_iter().nth(idx).into_iter().collect()
        }
        FieldTake::Range { from, to } => {
            let start = usize::try_from(from.saturating_sub(1)).unwrap_or(usize::MAX);
            let count = usize::try_from(to.saturating_sub(*from).saturating_add(1)).unwrap_or(0);
            values.into_iter().skip(start).take(count).collect()
        }
        FieldTake::Filter { contains } => values
            .into_iter()
            .filter(|v| match v {
                Value::String(s) => s.contains(contains.as_str()),
                other => other.to_string().contains(contains.as_str()),
            })
            .collect(),
    };
    *total_taken_so_far = total_taken_so_far.saturating_add(kept.len());
    kept
}

/// Applies `several` cardinality policy over matched elements inside a single item.
pub fn apply_field_several(
    field_name: &str,
    values: Vec<Value>,
    several: FieldSeveral,
) -> Result<Value, StepRunnerError> {
    match several {
        FieldSeveral::Fail => {
            if values.len() > 1 {
                Err(StepRunnerError::MultipleMatches {
                    field: field_name.to_owned(),
                })
            } else {
                Ok(values.into_iter().next().unwrap_or(Value::Null))
            }
        }
        FieldSeveral::First => Ok(values.into_iter().next().unwrap_or(Value::Null)),
        FieldSeveral::List => Ok(Value::Array(values)),
    }
}

/// Resolves a plain `dataPath` (`$.items`, `$.meta.next`, `$["next-url"]`, `$.rows[0]`) against
/// a JSON document without compiling any regex.
pub fn extract_json_data_path<'a>(root: &'a Value, path: &str) -> Option<&'a Value> {
    let rest = path.strip_prefix('$')?;
    let mut current = root;
    let bytes = rest.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        match bytes[i] {
            b'.' => {
                i += 1;
                let start = i;
                while i < bytes.len() && bytes[i] != b'.' && bytes[i] != b'[' {
                    i += 1;
                }
                let key = &rest[start..i];
                current = current.as_object()?.get(key)?;
            }
            b'[' => {
                i += 1;
                if i < bytes.len() && bytes[i] == b'"' {
                    i += 1;
                    let start = i;
                    while i < bytes.len() && bytes[i] != b'"' {
                        i += 1;
                    }
                    let key = &rest[start..i];
                    if i + 1 >= bytes.len() || bytes[i] != b'"' || bytes[i + 1] != b']' {
                        return None;
                    }
                    i += 2;
                    current = current.as_object()?.get(key)?;
                } else {
                    let start = i;
                    while i < bytes.len() && bytes[i] != b']' {
                        i += 1;
                    }
                    if i >= bytes.len() {
                        return None;
                    }
                    let idx: usize = rest[start..i].parse().ok()?;
                    i += 1;
                    current = current.as_array()?.get(idx)?;
                }
            }
            _ => return None,
        }
    }

    Some(current)
}
