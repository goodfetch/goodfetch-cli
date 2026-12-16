use serde::{Deserialize, Serialize};

/// HTTP response header advertising the region-derived telemetry consent posture.
pub const TELEMETRY_MODE_HEADER: &str = "X-Goodfetch-Telemetry-Mode";

/// Telemetry consent posture for a region.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TelemetryMode {
    /// Telemetry stays off until the user explicitly opts in.
    OptIn,
    /// Telemetry is enabled by default with a concise first-run notice and simple opt-out.
    OptOut,
}

impl TelemetryMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OptIn => "opt-in",
            Self::OptOut => "opt-out",
        }
    }
}

/// The 40 ISO 3166-1 alpha-2 country and territory codes where CLI telemetry stays off until
/// explicit user opt-in:
/// - EU 27
/// - EU outermost / overseas territories (`AX`, `GF`, `GP`, `MF`, `MQ`, `RE`, `YT`)
/// - Non-EU EEA (`IS`, `LI`, `NO`)
/// - Additional opt-in jurisdictions (`GB`, `CH`, `BR`)
pub const OPT_IN_COUNTRY_CODES: [&str; 40] = [
    // EU 27
    "AT", "BE", "BG", "CY", "CZ", "DE", "DK", "EE", "ES", "FI", "FR", "GR", "HR", "HU", "IE", "IT",
    "LT", "LU", "LV", "MT", "NL", "PL", "PT", "RO", "SE", "SI", "SK",
    // EU outermost and overseas territories
    "AX", "GF", "GP", "MF", "MQ", "RE", "YT", // Non-EU EEA
    "IS", "LI", "NO", // Additional opt-in jurisdictions
    "GB", "CH", "BR",
];

/// All 249 officially assigned ISO 3166-1 alpha-2 codes (sorted for binary search).
/// Only a recognized code outside `OPT_IN_COUNTRY_CODES` yields `OptOut`; placeholder or
/// user-assigned codes such as `XX`, `ZZ`, `EU`, `XK`, or `T1` fail closed to `OptIn`.
const KNOWN_COUNTRY_CODES: [&str; 249] = [
    "AD", "AE", "AF", "AG", "AI", "AL", "AM", "AO", "AQ", "AR", "AS", "AT", "AU", "AW", "AX", "AZ",
    "BA", "BB", "BD", "BE", "BF", "BG", "BH", "BI", "BJ", "BL", "BM", "BN", "BO", "BQ", "BR", "BS",
    "BT", "BV", "BW", "BY", "BZ", "CA", "CC", "CD", "CF", "CG", "CH", "CI", "CK", "CL", "CM", "CN",
    "CO", "CR", "CU", "CV", "CW", "CX", "CY", "CZ", "DE", "DJ", "DK", "DM", "DO", "DZ", "EC", "EE",
    "EG", "EH", "ER", "ES", "ET", "FI", "FJ", "FK", "FM", "FO", "FR", "GA", "GB", "GD", "GE", "GF",
    "GG", "GH", "GI", "GL", "GM", "GN", "GP", "GQ", "GR", "GS", "GT", "GU", "GW", "GY", "HK", "HM",
    "HN", "HR", "HT", "HU", "ID", "IE", "IL", "IM", "IN", "IO", "IQ", "IR", "IS", "IT", "JE", "JM",
    "JO", "JP", "KE", "KG", "KH", "KI", "KM", "KN", "KP", "KR", "KW", "KY", "KZ", "LA", "LB", "LC",
    "LI", "LK", "LR", "LS", "LT", "LU", "LV", "LY", "MA", "MC", "MD", "ME", "MF", "MG", "MH", "MK",
    "ML", "MM", "MN", "MO", "MP", "MQ", "MR", "MS", "MT", "MU", "MV", "MW", "MX", "MY", "MZ", "NA",
    "NC", "NE", "NF", "NG", "NI", "NL", "NO", "NP", "NR", "NU", "NZ", "OM", "PA", "PE", "PF", "PG",
    "PH", "PK", "PL", "PM", "PN", "PR", "PS", "PT", "PW", "PY", "QA", "RE", "RO", "RS", "RU", "RW",
    "SA", "SB", "SC", "SD", "SE", "SG", "SH", "SI", "SJ", "SK", "SL", "SM", "SN", "SO", "SR", "SS",
    "ST", "SV", "SX", "SY", "SZ", "TC", "TD", "TF", "TG", "TH", "TJ", "TK", "TL", "TM", "TN", "TO",
    "TR", "TT", "TV", "TW", "TZ", "UA", "UG", "UM", "US", "UY", "UZ", "VA", "VC", "VE", "VG", "VI",
    "VN", "VU", "WF", "WS", "YE", "YT", "ZA", "ZM", "ZW",
];

/// Returns `OptOut` only for a recognized ISO 3166-1 alpha-2 country code outside the 40-code
/// opt-in list; missing, empty, or unrecognized codes always fail closed to `OptIn`.
pub fn telemetry_mode_for_country(country: Option<&str>) -> TelemetryMode {
    let Some(raw) = country else {
        return TelemetryMode::OptIn;
    };
    let trimmed = raw.trim();
    if trimmed.len() != 2 || !trimmed.is_ascii() {
        return TelemetryMode::OptIn;
    }
    let normalized = trimmed.to_ascii_uppercase();
    if KNOWN_COUNTRY_CODES
        .binary_search(&normalized.as_str())
        .is_err()
    {
        return TelemetryMode::OptIn;
    }
    if OPT_IN_COUNTRY_CODES.contains(&normalized.as_str()) {
        return TelemetryMode::OptIn;
    }
    TelemetryMode::OptOut
}

/// Parses an `X-Goodfetch-Telemetry-Mode` header value (`opt-in` or `opt-out`).
pub fn parse_telemetry_mode_header(value: Option<&str>) -> Option<TelemetryMode> {
    let trimmed = value?.trim();
    if trimmed.eq_ignore_ascii_case("opt-in") {
        Some(TelemetryMode::OptIn)
    } else if trimmed.eq_ignore_ascii_case("opt-out") {
        Some(TelemetryMode::OptOut)
    } else {
        None
    }
}
