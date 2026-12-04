//! CLI parsing unit tests for public clap types (top-level and protocol flags).

use clap::Parser;

use brute::cli::{Cli, Command, HttpUrlScheme, Protocol, ProtocolArgs, WinrmShellType};

mod core_flags;
mod protocol_flags;
