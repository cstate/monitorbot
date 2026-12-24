//! `util.parseArgs({ args, options, allowPositionals })` with the same error texts.
use std::collections::VecDeque;

use crate::prelude::*;

pub struct Parsed {
    /// The text of each option, or true for one without a text.
    pub values: V,
    pub positionals: Vec<String>,
}
/// `options`: the names, and whether each one takes a text.
pub fn parse_args(args: &[String], options: &[(&str, bool)], positionals: bool) -> Result<Parsed> {
    let wrong = |code: &str, message: String| Err(Error::named("TypeError", message).code(code));
    let takes_text = |name: &str| options.iter().find(|(known, _)| *known == name).map(|(_, text)| *text);
    let mut out = Parsed { values: V::obj(), positionals: Vec::new() };
    let mut rest: VecDeque<String> = args.iter().cloned().collect();
    while let Some(arg) = rest.pop_front() {
        let units = text::len(&arg);
        if arg == "--" {
            if let (Some(first), false) = (rest.front(), positionals) {
                return unexpected(first);
            }
            out.positionals.extend(rest);
            break;
        }
        // No option here has a short name, so `-abc` is `-a`, which nobody knows.
        if units >= 2 && arg.starts_with('-') && !arg.starts_with("--") {
            return unknown(&format!("-{}", text::slice(&arg, 1, Some(2))), positionals);
        }
        if units <= 2 || !arg.starts_with("--") {
            if !positionals {
                return unexpected(&arg);
            }
            out.positionals.push(arg);
            continue;
        }
        let (name, inline) = match arg[3..].find('=') {
            Some(at) => (arg[2..at + 3].to_string(), Some(arg[at + 4..].to_string())),
            None => (arg[2..].to_string(), None),
        };
        let raw = format!("--{name}");
        match (takes_text(&name), inline) {
            (None, _) => return unknown(&raw, positionals),
            (Some(false), Some(_)) => return wrong("ERR_PARSE_ARGS_INVALID_OPTION_VALUE", format!("Option '{raw}' does not take an argument")),
            (Some(false), None) => out.values.set(&name, true),
            (Some(true), Some(value)) => out.values.set(&name, value),
            (Some(true), None) => {
                let Some(value) = rest.pop_front() else { return wrong("ERR_PARSE_ARGS_INVALID_OPTION_VALUE", format!("Option '{raw} <value>' argument missing")) };
                if value.len() > 1 && value.starts_with('-') {
                    return wrong(
                        "ERR_PARSE_ARGS_INVALID_OPTION_VALUE",
                        format!("Option '{raw}' argument is ambiguous.\nDid you forget to specify the option argument for '{raw}'?\nTo specify an option argument starting with a dash use '{raw}=-XYZ'."),
                    );
                }
                out.values.set(&name, value);
            }
        }
    }
    Ok(out)
}
fn unknown(option: &str, positionals: bool) -> Result<Parsed> {
    let hint = if positionals { format!(". To specify a positional argument starting with a '-', place it at the end of the command after '--', as in '-- {}", v(option).json()) } else { String::new() };
    Err(Error::named("TypeError", format!("Unknown option '{option}'{hint}")).code("ERR_PARSE_ARGS_UNKNOWN_OPTION"))
}
fn unexpected(argument: &str) -> Result<Parsed> {
    Err(Error::named("TypeError", format!("Unexpected argument '{argument}'. This command does not take positional arguments")).code("ERR_PARSE_ARGS_UNEXPECTED_POSITIONAL"))
}
