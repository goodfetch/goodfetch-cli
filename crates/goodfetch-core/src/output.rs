use std::io::{self, Write};
use std::process;

use serde::{Deserialize, Serialize};

/// Semantic CLI exit codes documented across all commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ExitCode {
    /// Command succeeded.
    Success = 0,
    /// Run, build, or general failure.
    General = 1,
    /// Authentication or permission failure.
    Auth = 2,
    /// Invalid manifest, input, argument, or schema.
    InvalidInput = 3,
    /// Timeout or user-aborted operation.
    Timeout = 4,
    /// Requested resource, Recipe, version, or file not found.
    NotFound = 5,
}

impl ExitCode {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn as_i32(self) -> i32 {
        self as i32
    }
}

impl From<ExitCode> for process::ExitCode {
    fn from(code: ExitCode) -> Self {
        Self::from(code.as_u8())
    }
}

/// Output formatting mode for CLI commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputMode {
    Human,
    Json,
}

impl OutputMode {
    pub const fn is_json(self) -> bool {
        matches!(self, Self::Json)
    }
}

/// Structured error body emitted on `stdout` under `--json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsonErrorBody {
    pub code: String,
    pub message: String,
    pub exit_code: u8,
}

/// Top-level JSON error envelope emitted on `stdout` under `--json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsonErrorEnvelope {
    pub error: JsonErrorBody,
}

/// Serializes `value` as compact single-line JSON followed by `\n`.
pub fn write_json<W: Write, T: Serialize>(writer: &mut W, value: &T) -> io::Result<()> {
    serde_json::to_writer(&mut *writer, value)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    writer.write_all(b"\n")?;
    writer.flush()
}

/// Writes `value` as JSON directly to `stdout`.
pub fn print_json<T: Serialize>(value: &T) -> io::Result<()> {
    let stdout = io::stdout();
    let mut handle = stdout.lock();
    write_json(&mut handle, value)
}

/// Writes an error either as a strict JSON envelope on `stdout` (`OutputMode::Json`) or as a
/// concise human message on `stderr` (`OutputMode::Human`).
pub fn write_error<WOut: Write, WErr: Write>(
    mode: OutputMode,
    stdout: &mut WOut,
    stderr: &mut WErr,
    code: &str,
    message: &str,
    exit_code: ExitCode,
) -> io::Result<()> {
    match mode {
        OutputMode::Json => {
            let envelope = JsonErrorEnvelope {
                error: JsonErrorBody {
                    code: code.to_owned(),
                    message: message.to_owned(),
                    exit_code: exit_code.as_u8(),
                },
            };
            write_json(stdout, &envelope)
        }
        OutputMode::Human => {
            writeln!(stderr, "error ({code}): {message}")?;
            stderr.flush()
        }
    }
}

/// Prints an error respecting `mode` (`stdout` JSON vs `stderr` human).
pub fn print_error(mode: OutputMode, code: &str, message: &str, exit_code: ExitCode) {
    let stdout = io::stdout();
    let stderr = io::stderr();
    let mut out_lock = stdout.lock();
    let mut err_lock = stderr.lock();
    let _ = write_error(mode, &mut out_lock, &mut err_lock, code, message, exit_code);
}
