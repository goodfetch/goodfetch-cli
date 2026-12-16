use std::io::{self, IsTerminal, Read, Write};

use clap::{Args, Subcommand};
use goodfetch_core::output::{write_error, write_json};
use goodfetch_core::{CliContext, CommandOutcome, OutputMode};
use goodfetch_vault::{MAX_SECRET_BYTES, Namespace, VaultError};
use zeroize::Zeroizing;

use crate::http::{CloudClientError, open_vault};

const MAX_SECRET_NAME_LEN: usize = 128;

/// CLI arguments for `goodfetch secret`.
#[derive(Debug, Args)]
pub struct SecretArgs {
    #[command(subcommand)]
    pub action: SecretAction,
}

/// Subcommands under `goodfetch secret` (`set`, `list`, `rm`).
#[derive(Debug, Subcommand)]
pub enum SecretAction {
    /// Store a local Secret in the encrypted vault (reads strictly from masked TTY prompt or stdin).
    Set(SecretSetArgs),
    /// List stored local Secret names (never prints Secret values).
    List,
    /// Remove a local Secret from the encrypted vault.
    Rm(SecretRmArgs),
}

#[derive(Debug, Args)]
pub struct SecretSetArgs {
    /// Name of the local Secret to store.
    pub name: String,

    /// Hidden catch-all that rejects positional secret values so secrets never leak in argv/shell history.
    #[arg(hide = true)]
    pub positional_value_refused: Vec<String>,
}

#[derive(Debug, Args)]
pub struct SecretRmArgs {
    /// Name of the local Secret to remove.
    pub name: String,
}

/// Validates a local Secret name (`1..=128` printable non-whitespace ASCII characters).
pub fn validate_secret_name(name: &str) -> Result<(), CloudClientError> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_SECRET_NAME_LEN {
        return Err(CloudClientError::invalid_input(
            "invalid_secret_name",
            format!("secret name must be 1-{MAX_SECRET_NAME_LEN} bytes"),
        ));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_graphic() && !matches!(b, b'/' | b'\\'))
    {
        return Err(CloudClientError::invalid_input(
            "invalid_secret_name",
            "secret name must contain only printable ASCII characters without spaces or slashes",
        ));
    }
    Ok(())
}

/// Reads a Secret value from `reader` (or masked TTY when `is_tty` is true), enforces the 64 KiB
/// cap, and stores it in `Namespace::Secrets`.
pub fn set_secret_from_reader<R: Read>(
    ctx: &CliContext,
    name: &str,
    reader: R,
    is_tty: bool,
) -> Result<(), CloudClientError> {
    validate_secret_name(name)?;

    let value: Zeroizing<Vec<u8>> = if is_tty {
        let stderr = io::stderr();
        let mut err = stderr.lock();
        let _ = write!(err, "Enter value for secret `{name}`: ");
        let _ = err.flush();
        drop(err);

        let raw = Zeroizing::new(rpassword::read_password().map_err(|err| {
            CloudClientError::general(
                "secret_read_error",
                format!("failed to read masked secret from terminal: {err}"),
            )
        })?);
        let trimmed = raw.trim_end_matches(['\r', '\n']);
        Zeroizing::new(trimmed.as_bytes().to_vec())
    } else {
        let mut buf = Zeroizing::new(Vec::new());
        let cap = u64::try_from(MAX_SECRET_BYTES + 1).unwrap_or(u64::MAX);
        reader.take(cap).read_to_end(&mut buf).map_err(|err| {
            CloudClientError::general(
                "secret_read_error",
                format!("failed to read secret from stdin: {err}"),
            )
        })?;
        buf
    };

    if value.is_empty() {
        return Err(CloudClientError::invalid_input(
            "empty_secret",
            "secret value must not be empty",
        ));
    }
    if value.len() > MAX_SECRET_BYTES {
        return Err(CloudClientError::Vault(VaultError::SecretTooLarge {
            size_bytes: value.len(),
            max_bytes: MAX_SECRET_BYTES,
        }));
    }

    let vault = open_vault(ctx)?;
    vault.set(Namespace::Secrets, name, &value)?;
    Ok(())
}

/// Executes `goodfetch secret <set|list|rm>`.
pub fn dispatch_secret(args: SecretArgs, ctx: &CliContext) -> CommandOutcome {
    let stdout = io::stdout();
    let stderr = io::stderr();
    let mut out_lock = stdout.lock();
    let mut err_lock = stderr.lock();
    dispatch_secret_with_io(args, ctx, &mut out_lock, &mut err_lock)
}

/// Executes `goodfetch secret <set|list|rm>` writing output to caller-provided `stdout`/`stderr`.
pub fn dispatch_secret_with_io<WOut: Write, WErr: Write>(
    args: SecretArgs,
    ctx: &CliContext,
    stdout: &mut WOut,
    stderr: &mut WErr,
) -> CommandOutcome {
    let result = match args.action {
        SecretAction::Set(set_args) => run_secret_set(set_args, ctx, stdout),
        SecretAction::List => run_secret_list(ctx, stdout),
        SecretAction::Rm(rm_args) => run_secret_rm(rm_args, ctx, stdout),
    };
    match result {
        Ok(outcome) => outcome,
        Err(err) => {
            let code = err.exit_code();
            let _ = write_error(
                ctx.output,
                stdout,
                stderr,
                err.error_code(),
                &err.to_string(),
                code,
            );
            CommandOutcome::with_exit(code)
        }
    }
}

fn run_secret_set<WOut: Write>(
    args: SecretSetArgs,
    ctx: &CliContext,
    stdout: &mut WOut,
) -> Result<CommandOutcome, CloudClientError> {
    if !args.positional_value_refused.is_empty() {
        return Err(CloudClientError::invalid_input(
            "secret_value_in_argv",
            "passing secret values as CLI arguments is refused so secrets never leak in shell history or process lists; pipe the value via stdin or enter it interactively at the prompt",
        ));
    }
    let stdin = io::stdin();
    let is_tty = stdin.is_terminal();
    let lock = stdin.lock();
    set_secret_from_reader(ctx, &args.name, lock, is_tty)?;

    match ctx.output {
        OutputMode::Json => {
            let _ = write_json(
                stdout,
                &serde_json::json!({
                    "name": args.name,
                    "stored": true,
                }),
            );
        }
        OutputMode::Human => {
            let _ = writeln!(
                stdout,
                "Stored secret `{}` in the local encrypted vault.",
                args.name
            );
        }
    }
    Ok(CommandOutcome::ok())
}

fn run_secret_list<WOut: Write>(
    ctx: &CliContext,
    stdout: &mut WOut,
) -> Result<CommandOutcome, CloudClientError> {
    let vault = open_vault(ctx)?;
    let names = vault.list(Namespace::Secrets)?;

    match ctx.output {
        OutputMode::Json => {
            let _ = write_json(
                stdout,
                &serde_json::json!({
                    "secrets": names,
                }),
            );
        }
        OutputMode::Human => {
            if names.is_empty() {
                let _ = writeln!(stdout, "No local secrets stored.");
            } else {
                for name in names {
                    let _ = writeln!(stdout, "{name}");
                }
            }
        }
    }
    Ok(CommandOutcome::ok())
}

fn run_secret_rm<WOut: Write>(
    args: SecretRmArgs,
    ctx: &CliContext,
    stdout: &mut WOut,
) -> Result<CommandOutcome, CloudClientError> {
    validate_secret_name(&args.name)?;
    let vault = open_vault(ctx)?;
    let removed = vault.remove(Namespace::Secrets, &args.name)?;
    if !removed {
        return Err(CloudClientError::not_found(
            "secret_not_found",
            format!("secret `{}` was not found in the local vault", args.name),
        ));
    }

    match ctx.output {
        OutputMode::Json => {
            let _ = write_json(
                stdout,
                &serde_json::json!({
                    "name": args.name,
                    "removed": true,
                }),
            );
        }
        OutputMode::Human => {
            let _ = writeln!(
                stdout,
                "Removed secret `{}` from the local encrypted vault.",
                args.name
            );
        }
    }
    Ok(CommandOutcome::ok())
}
