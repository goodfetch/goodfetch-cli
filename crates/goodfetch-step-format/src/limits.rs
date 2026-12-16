use serde::{Deserialize, Serialize};

/// Canonical step-list format major version (`steps.json` and `goodfetch-cloud.toml`).
pub const STEP_FORMAT_VERSION: &str = "1";

/// Canonical step-list entry filename.
pub const STEPS_FILE: &str = "steps.json";

/// Canonical cloud manifest filename paired with `steps.json`.
pub const CLOUD_MANIFEST_FILE: &str = "goodfetch-cloud.toml";

/// Framework manifest filename forbidden from coexisting with a step-list package.
pub const RECIPE_MANIFEST_FILE: &str = "goodfetch-recipe.toml";

/// Optional companion JSON Schema filename for typed Recipe inputs.
pub const INPUT_SCHEMA_FILE: &str = "input.schema.json";

/// JSON Schema dialect used for emitted `steps.schema.json` and `input.schema.json`.
pub const JSON_SCHEMA_DIALECT: &str = "https://json-schema.org/draft/2020-12/schema";

/// Default maximum steps in a step-list document (`stepList.maxSteps`).
pub const DEFAULT_MAX_STEPS: usize = 100;

/// Default maximum actions per step (`stepList.maxActionsPerStep`).
pub const DEFAULT_MAX_ACTIONS_PER_STEP: usize = 100;

/// Default maximum extracts / extracted fields per step (`stepList.maxExtractsPerStep`).
pub const DEFAULT_MAX_EXTRACTS_PER_STEP: usize = 200;

/// Default maximum finite pagination page cap (`stepList.maxPageCap`).
pub const DEFAULT_MAX_PAGE_CAP: u64 = 100_000;

/// Default maximum cumulative `on_error` retry sleep seconds per run
/// (`stepList.maxRetrySleepSecondsPerRun`).
pub const DEFAULT_MAX_RETRY_SLEEP_SECONDS_PER_RUN: u64 = 600;

pub const MAX_FRAMES: usize = 16;
pub const MAX_LADDER_RUNGS: usize = 16;
pub const MAX_CLEAN_STEPS: usize = 20;
pub const MAX_WHEN_SHOWS: usize = 10;
pub const MAX_INTERRUPTION_ACTIONS: usize = 5;
pub const MAX_KEPT_FILES: usize = 10;
pub const MAX_FOLLOW_RULES: usize = 50;
pub const MAX_URL_PATTERNS: usize = 50;
pub const MAX_SITEMAP_RULES: usize = 50;
pub const MAX_CARRY_FIELDS: usize = 100;
pub const MAX_DOMAINS: usize = 20;
pub const MAX_EXAMPLES: usize = 5;
pub const MAX_LIST_EXAMPLE_ITEMS: usize = 20;
pub const MAX_CHOICES: usize = 50;
pub const MAX_LISTED_ITEMS: usize = 1_000;
pub const LONGEST_TEXT: usize = 10_000;
pub const LONGEST_LABEL: usize = 100;
pub const LONGEST_DESCRIPTION: usize = 500;
pub const MAX_RETRIES: u64 = 10;
pub const MAX_RETRY_EVERY_SECONDS: u64 = 3_600;
pub const MAX_PLACE: u64 = 10_000;
pub const MAX_DATA_API_SIZE: u64 = 10_000;
pub const MAX_MICRO_EUROS: u64 = 1_000_000_000_000;
pub const MIN_SAFE_JSON_INT: i64 = -9_007_199_254_740_991;
pub const MAX_SAFE_JSON_INT: i64 = 9_007_199_254_740_991;

/// Configurable step-list ceilings matching the 5 `stepList.*` caps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct StepListCaps {
    pub max_steps: usize,
    pub max_actions_per_step: usize,
    pub max_extracts_per_step: usize,
    pub max_page_cap: u64,
    pub max_retry_sleep_seconds_per_run: u64,
}

impl Default for StepListCaps {
    fn default() -> Self {
        Self {
            max_steps: DEFAULT_MAX_STEPS,
            max_actions_per_step: DEFAULT_MAX_ACTIONS_PER_STEP,
            max_extracts_per_step: DEFAULT_MAX_EXTRACTS_PER_STEP,
            max_page_cap: DEFAULT_MAX_PAGE_CAP,
            max_retry_sleep_seconds_per_run: DEFAULT_MAX_RETRY_SLEEP_SECONDS_PER_RUN,
        }
    }
}
