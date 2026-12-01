//! Follow-up steps after writing configuration (`setup --quickstart`, `up`).
//!
//! Each step (login, device enroll, service install) runs as a child
//! `ownmesh` invocation. Under `--json` the child's stdout is captured and
//! folded into this command's single envelope, so `setup --quickstart --json`
//! prints exactly one JSON object even when a step fails midway. Without
//! `--json` the child shares the terminal and prints as usual.

use crate::cli::Cli;
use crate::commands::fail::note_envelope_emitted;
use ownmesh_domain::ExitCode;
use serde_json::{json, Value};
use std::process::{Command, Stdio};

/// One follow-up `ownmesh` invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    name: &'static str,
    argv: Vec<String>,
}

impl Step {
    pub fn new(name: &'static str, argv: &[&str]) -> Self {
        Self {
            name,
            argv: argv.iter().map(|arg| (*arg).to_owned()).collect(),
        }
    }

    /// Append extra arguments.
    #[must_use]
    pub fn with_args(mut self, args: &[&str]) -> Self {
        self.argv.extend(args.iter().map(|arg| (*arg).to_owned()));
        self
    }
}

fn exit_from(code: Option<i32>) -> ExitCode {
    ExitCode::all_error_codes()
        .into_iter()
        .find(|exit| Some(exit.code()) == code)
        .unwrap_or(ExitCode::Internal)
}

/// Outcome of one step for the combined envelope.
struct StepOutcome {
    name: &'static str,
    exit: Option<ExitCode>,
    output: Value,
}

fn run_step(cli: &Cli, step: &Step) -> StepOutcome {
    let exe = match std::env::current_exe() {
        Ok(exe) => exe,
        Err(err) => {
            return StepOutcome {
                name: step.name,
                exit: Some(ExitCode::Internal),
                output: json!({ "error": { "message": format!("cannot locate ownmesh: {err}") } }),
            };
        }
    };
    let mut command = Command::new(exe);
    if cli.json {
        command.arg("--json");
    }
    if let Some(lang) = &cli.lang {
        command.arg("--lang").arg(lang);
    }
    // `output()` pipes any stream left unset, so set all three explicitly:
    // a human-mode step shares this terminal, a JSON step is captured.
    command
        .args(&step.argv)
        .stdin(Stdio::inherit())
        .stderr(Stdio::inherit())
        .stdout(if cli.json {
            Stdio::piped()
        } else {
            Stdio::inherit()
        });
    match command.output() {
        Ok(output) => {
            let text = String::from_utf8_lossy(&output.stdout);
            let parsed = serde_json::from_str::<Value>(text.trim()).unwrap_or(Value::Null);
            StepOutcome {
                name: step.name,
                exit: (!output.status.success()).then(|| exit_from(output.status.code())),
                output: parsed,
            }
        }
        Err(err) => StepOutcome {
            name: step.name,
            exit: Some(ExitCode::Internal),
            output: json!({ "error": { "message": format!("failed to run step: {err}") } }),
        },
    }
}

/// Print `payload` (or `human`), run `steps` in order, stop at the first
/// failure, and emit exactly one result.
pub fn emit_with_steps(
    cli: &Cli,
    payload: Value,
    human: impl FnOnce(),
    steps: &[Step],
) -> Result<(), ExitCode> {
    if !cli.json {
        human();
        for step in steps {
            if let Some(exit) = run_step(cli, step).exit {
                return Err(exit);
            }
        }
        return Ok(());
    }
    let mut results = Vec::new();
    let mut failure = None;
    for step in steps {
        let outcome = run_step(cli, step);
        results.push(json!({
            "step": outcome.name,
            "ok": outcome.exit.is_none(),
            "result": outcome.output,
        }));
        if let Some(exit) = outcome.exit {
            failure = Some((outcome.name, exit, outcome.output));
            break;
        }
    }
    let mut envelope = match payload {
        Value::Object(map) => Value::Object(map),
        other => json!({ "result": other }),
    };
    envelope["schema_version"] = json!(1);
    if !steps.is_empty() {
        envelope["steps"] = Value::Array(results);
    }
    let result = match failure {
        None => {
            envelope["ok"] = json!(true);
            Ok(())
        }
        Some((name, exit, output)) => {
            let child = &output["error"];
            envelope["ok"] = json!(false);
            envelope["exit_code"] = json!(exit.code());
            envelope["error"] = json!({
                "code": child["code"].as_str().unwrap_or(crate::commands::fail::code_for(exit)),
                "message": format!(
                    "step `{name}` failed: {}",
                    child["message"].as_str().unwrap_or(exit.meaning())
                ),
                "hint": "earlier steps completed; fix the cause and rerun the failed step",
            });
            Err(exit)
        }
    };
    println!("{envelope}");
    note_envelope_emitted();
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn child_exit_codes_map_back_to_the_taxonomy() {
        assert_eq!(exit_from(Some(3)), ExitCode::Authentication);
        assert_eq!(exit_from(Some(8)), ExitCode::DependencyUnavailable);
        assert_eq!(exit_from(None), ExitCode::Internal);
        assert_eq!(exit_from(Some(42)), ExitCode::Internal);
    }

    #[test]
    fn steps_carry_exact_argv() {
        let step = Step::new("enroll", &["device", "enroll"]).with_args(&["--name", "a b"]);
        assert_eq!(step.argv, ["device", "enroll", "--name", "a b"]);
    }
}
