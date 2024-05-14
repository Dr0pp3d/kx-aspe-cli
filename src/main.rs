use clap::{arg, crate_version, value_parser, Command};
use clap_complete::Shell;
use commands::CommandError;
use owo_colors::OwoColorize;
use serde::{Deserialize, Serialize};

mod ariadne_profile;
mod aspe_identifier;
mod aspe_request;
mod commands;
mod constants;
mod encryptedsecretkey;
mod filesystem;
mod helpers;
mod secretkey;

/// The supported cryptographic protocols
#[derive(Debug, Copy, Clone, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum KeyType {
    Ed25519,
    Undefined,
}

fn cli() -> Command {
    Command::new("kx-aspe")
        .about("Keyoxide profile generator using ASPE")
        .version(crate_version!())
        .subcommand_required(true)
        .arg_required_else_help(true)
        .allow_external_subcommands(true)
        .arg(
            arg!(-p --profile [PROFILE_ID] "The name of the profile")
                .default_value("default")
                .global(true),
        )
        .disable_help_subcommand(true)
        .subcommand(
            Command::new("init")
                .about("Initialize a new profile")
                .arg(arg!(-f --force "Overwrite an existing profile")),
        )
        .subcommand(Command::new("inspect").about("View information about a profile"))
        .subcommand(
            Command::new("set")
                .about("Set a profile's details and information")
                .subcommand_required(true)
                .arg_required_else_help(true)
                .subcommand(
                    Command::new("name")
                        .about("Set the name shown on the profile page")
                        .arg(arg!(<NAME> "The name shown on the profile page"))
                        .arg_required_else_help(true),
                )
                .subcommand(
                    Command::new("description")
                        .about("Set the profile's description")
                        .arg(arg!(<DESCRIPTION> "The profile's desciption"))
                        .arg_required_else_help(true),
                )
                .subcommand(
                    Command::new("aspe")
                        .about("Set the profile's ASPE identifier")
                        .arg(arg!(<ASPE> "The profile's ASPE identifier"))
                        .arg_required_else_help(true),
                )
                .subcommand(
                    Command::new("key").about("Set the profile's cryptographic key (interactive)"),
                ),
        )
        .subcommand(
            Command::new("add")
                .about("Add data to a profile")
                .subcommand_required(true)
                .arg_required_else_help(true)
                .subcommand(
                    Command::new("claim")
                        .about("Add an identity claim")
                        .arg(arg!(<URI> "The identity claim URI"))
                        .arg_required_else_help(true),
                ),
        )
        .subcommand(
            Command::new("remove")
                .about("Remove data from a profile")
                .subcommand_required(true)
                .arg_required_else_help(true)
                .subcommand(
                    Command::new("claim")
                        .about("Remove an identity claim")
                        .arg(arg!(<URI> "The identity claim URI"))
                        .arg_required_else_help(true),
                ),
        )
        .subcommand(
            Command::new("generate")
                .about("Generate proofs for your identity claims")
                .subcommand_required(true)
                .arg_required_else_help(true)
                .subcommand(Command::new("proof").about("Generate an identity proof")),
        )
        .subcommand(
            Command::new("upload")
            .about("Upload a profile to an ASPE server")
            .arg(arg!(-n --"dry-run" ... "Don't upload the profile, display the data that would be uploaded"))
        )
        .subcommand(
            Command::new("delete")
            .about("Delete a profile from an ASPE server")
            .arg(arg!(-n --"dry-run" ... "Don't delete the profile, display the data that would be uploaded"))
        )
        .subcommand(
            Command::new("receive")
                .about("Receive a profile using its ASPE identifier")
                .arg(arg!(<ASPE> "The profile's ASPE identifier"))
                .arg_required_else_help(true),
        )
        .subcommand(
            Command::new("completions")
                .about("Generate shell completions")
                .arg(
                    arg!(<SHELL> "The shell to generate completions for")
                        .value_parser(value_parser!(Shell))
                ).arg_required_else_help(true),
        )
}

#[tokio::main]
async fn main() {
    let matches = cli().get_matches();

    match matches.subcommand() {
        Some(("init", sub_matches)) => {
            handle_command(commands::init(sub_matches));
        }
        Some(("inspect", sub_matches)) => {
            handle_command(commands::inspect(sub_matches));
        }
        Some(("set", sub_matches)) => match sub_matches.subcommand() {
            Some(("name", sub_matches)) => {
                handle_command(commands::set_name(sub_matches));
            }
            Some(("description", sub_matches)) => {
                handle_command(commands::set_description(sub_matches));
            }
            Some(("aspe", sub_matches)) => {
                handle_command(commands::set_aspe_uri(sub_matches));
            }
            Some(("key", _sub_matches)) => {
                handle_command(commands::set_key(sub_matches));
            }
            _ => {
                println!("Command was not recognized. Run `kx-aspe -h` for help.");
            }
        },
        Some(("add", sub_matches)) => match sub_matches.subcommand() {
            Some(("claim", sub_matches)) => {
                handle_command(commands::add_claim(sub_matches));
            }
            _ => {
                println!("Command was not recognized. Run `kx-aspe -h` for help.");
            }
        },
        Some(("remove", sub_matches)) => match sub_matches.subcommand() {
            Some(("claim", sub_matches)) => {
                handle_command(commands::remove_claim(sub_matches));
            }
            _ => {
                println!("Command was not recognized. Run `kx-aspe -h` for help.");
            }
        },
        Some(("generate", sub_matches)) => match sub_matches.subcommand() {
            Some(("proof", sub_matches)) => {
                handle_command(commands::generate_proof(sub_matches));
            }
            _ => {
                println!("Command was not recognized. Run `kx-aspe -h` for help.");
            }
        },
        Some(("upload", sub_matches)) => {
            handle_command(commands::upload(sub_matches).await);
        }
        Some(("delete", sub_matches)) => {
            handle_command(commands::delete_from_server(sub_matches).await);
        }
        Some(("receive", sub_matches)) => {
            handle_command(commands::receive(sub_matches).await);
        }
        Some(("completions", sub_matches)) => {
            handle_command(commands::completions(sub_matches));
        }
        _ => {
            println!("Command was not recognized. Run `kx-aspe -h` for help.");
        }
    }
}

/// Display the eventual error returned by a command function
fn handle_command(res: Result<(), CommandError>) {
    if let Err(err) = res {
        println!("{} {}", "✗".bold().red(), err);
    }
}
