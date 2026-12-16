use clap::Args;
use goodfetch_core::output::print_json;
use goodfetch_core::{CliContext, CommandOutcome, OutputMode};

/// Bundled offline agent skill Markdown document (`goodfetch help --skill`).
pub const BUNDLED_SKILL_MD: &str = include_str!("../docs/SKILL.md");

/// Arguments for `goodfetch help`.
#[derive(Debug, Clone, Args)]
pub struct HelpArgs {
    /// Print the bundled offline agent skill document (`SKILL.md`).
    #[arg(long)]
    pub skill: bool,
}

/// Dispatches `goodfetch help` (strictly offline, zero network calls).
pub fn dispatch_help(args: HelpArgs, ctx: &CliContext) -> CommandOutcome {
    if args.skill {
        match ctx.output {
            OutputMode::Json => {
                let _ = print_json(&serde_json::json!({ "skill": BUNDLED_SKILL_MD }));
            }
            OutputMode::Human => {
                print!("{BUNDLED_SKILL_MD}");
            }
        }
        return CommandOutcome::ok().with_flag("--skill");
    }

    let summary = "Run `goodfetch --help` for full CLI flags or `goodfetch help --skill` for the offline agent skill guide.";
    match ctx.output {
        OutputMode::Json => {
            let _ = print_json(&serde_json::json!({
                "usage": summary,
                "commands": [
                    "run", "actor", "init", "validate", "doctor", "help",
                    "login", "logout", "whoami", "auth", "secret",
                    "push", "pull", "versions", "api", "telemetry", "upgrade"
                ]
            }));
        }
        OutputMode::Human => {
            println!("{summary}");
        }
    }
    CommandOutcome::ok()
}
