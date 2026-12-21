//! Password input. Passwords never come from command-line arguments.

use std::io::BufRead;

use zeroize::{Zeroize, Zeroizing};

use crate::CliError;
use crate::args::PasswordArgs;

/// Where the password comes from.
pub enum PasswordSource<'a> {
    Prompt,
    Stdin,
    Env(&'a str),
}

impl<'a> PasswordSource<'a> {
    pub fn from_args(args: &'a PasswordArgs) -> Self {
        if args.passwordStdin {
            PasswordSource::Stdin
        } else if let Some(var) = &args.passwordEnv {
            PasswordSource::Env(var)
        } else {
            PasswordSource::Prompt
        }
    }

    pub fn from_env_option(var: Option<&'a String>) -> Self {
        match var {
            Some(var) => PasswordSource::Env(var),
            None => PasswordSource::Prompt,
        }
    }

    pub fn uses_stdin(&self) -> bool {
        matches!(self, PasswordSource::Stdin)
    }

    /// Read a password. `confirm` asks twice when prompting interactively.
    pub fn read(&self, prompt: &str, confirm: bool) -> Result<Zeroizing<String>, CliError> {
        match self {
            PasswordSource::Stdin => {
                let mut line = Zeroizing::new(String::new());
                std::io::stdin().lock().read_line(&mut line).map_err(|e| {
                    CliError::usage(format!("cannot read password from stdin: {e}"))
                })?;
                let trimmed = line.trim_end_matches(['\r', '\n']).len();
                line.truncate(trimmed);
                Ok(line)
            }
            PasswordSource::Env(var) => match std::env::var(var) {
                Ok(mut value) => {
                    let out = Zeroizing::new(value.clone());
                    value.zeroize();
                    Ok(out)
                }
                Err(_) => Err(CliError::usage(format!(
                    "environment variable '{var}' is not set or not valid UTF-8"
                ))),
            },
            PasswordSource::Prompt => {
                let first = Zeroizing::new(
                    rpassword::prompt_password(prompt)
                        .map_err(|e| CliError::usage(format!(
                            "cannot read password from the terminal ({e}); use --password-stdin or --password-env"
                        )))?,
                );
                if confirm {
                    let second = Zeroizing::new(
                        rpassword::prompt_password("Repeat password: ")
                            .map_err(|e| CliError::usage(format!("cannot read password: {e}")))?,
                    );
                    if *first != *second {
                        return Err(CliError::usage("passwords do not match".to_string()));
                    }
                }
                Ok(first)
            }
        }
    }
}
