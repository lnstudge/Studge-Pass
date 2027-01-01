#![forbid(unsafe_code)]

//! The `studge` command-line client.

mod app;
mod commands;
mod config;
mod session;
mod vault_util;
use anyhow::Result;
use clap::{Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(name = "studge", version, about = "Studge Pass command-line client")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    Init {
        #[arg(long)]
        relay: Option<String>,
        #[arg(long)]
        folder: Option<String>,
        #[arg(long)]
        password_stdin: bool,
    },
    Login,
    Unlock {
        #[arg(long)]
        password_stdin: bool,
    },
    Lock,
    Status,
    Sync,
    List {
        #[arg(long)]
        vault: Option<String>,
    },
    Get {
        query: String,
        #[arg(long)]
        field: Option<String>,
        #[arg(long)]
        print: bool,
        #[arg(long)]
        password_stdin: bool,
    },
    Add {
        #[command(subcommand)]
        kind: AddKind,
    },
    Edit {
        query: String,
    },
    Rm {
        query: String,
    },
    Generate {
        #[arg(long, default_value_t = 20)]
        length: usize,
        #[arg(long)]
        symbols: bool,
        #[arg(long)]
        no_symbols: bool,
    },
    Totp {
        query: String,
    },
    Import {
        format: String,
        file: String,
    },
    Export {
        format: String,
        file: String,
        #[arg(long)]
        i_understand_this_is_plaintext: bool,
    },
    Health,
    Devices {
        #[command(subcommand)]
        action: DeviceAction,
    },
    Share {
        #[command(subcommand)]
        action: ShareAction,
    },
    Recovery {
        #[command(subcommand)]
        action: RecoveryAction,
    },
    Emergency {
        #[command(subcommand)]
        action: EmergencyAction,
    },
    Config,
    #[command(name = "__clear-clipboard", hide = true)]
    ClearClipboard,
}

#[derive(Debug, Subcommand)]
enum AddKind {
    Login {
        #[arg(long)]
        title: Option<String>,
        #[arg(long)]
        username: Option<String>,
        #[arg(long)]
        url: Option<String>,
        #[arg(long)]
        password_stdin: bool,
    },
}

#[derive(Debug, Subcommand)]
enum DeviceAction {
    List,
    Revoke { device: String },
}

#[derive(Debug, Subcommand)]
enum ShareAction {
    /// Create an invite link + one-time code for a vault (SPEC §9.6).
    Invite {
        #[arg(long)]
        vault: String,
        #[arg(long)]
        role: String,
    },
    /// Build the acceptance record for a link + code (invitee side).
    Accept {
        link: String,
        #[arg(long)]
        code: String,
    },
    /// Verify an acceptance MAC (owner side, constant time).
    Verify {
        link: String,
        #[arg(long)]
        code: String,
        #[arg(long)]
        acceptance: String,
    },
    /// Print the safety code against another account's KT entry (SPEC §9.4).
    SafetyCode {
        #[arg(long)]
        with: String,
    },
    /// List members and roles of a shared vault.
    List {
        #[arg(long)]
        vault: String,
    },
    /// Add a member (owner): appends a membership op locally.
    Add {
        #[arg(long)]
        vault: String,
        member: String,
        #[arg(long)]
        role: String,
        #[arg(long)]
        member_fingerprint: String,
    },
    /// Remove a member: appends a key_rotation op (SPEC §9.5).
    Remove {
        #[arg(long)]
        vault: String,
        member: String,
        /// Remaining members as MEMBER_HEX=XWING_PUBKEY_HEX (repeatable).
        #[arg(long)]
        wrap: Vec<String>,
    },
}

#[derive(Debug, Subcommand)]
enum RecoveryAction {
    /// Write the self-contained HTML recovery kit (SPEC §10.1, D-1207).
    Kit {
        #[arg(long)]
        out: String,
    },
    /// Arm or re-arm the guardian set (2-of-3, SPEC §10.6).
    GuardiansSet {
        /// Guardian KT entries as hex CBOR (repeatable, exactly 3).
        #[arg(long)]
        entry: Vec<String>,
        #[arg(long, default_value_t = 72)]
        window_hours: u64,
    },
    /// Show armed state and the lockout guard (SPEC §10.10).
    Status,
    /// New-device side: create a recovery request (SPEC §10.7).
    Request {
        #[arg(long)]
        account: String,
        #[arg(long)]
        device: String,
        #[arg(long, default_value_t = 1)]
        epoch: u64,
        /// Save the request key seed here (needed at finish).
        #[arg(long)]
        out: Option<String>,
    },
    /// Guardian side: approve a request (code gate first, R-1201).
    Approve {
        #[arg(long)]
        request: String,
        #[arg(long)]
        code: String,
        #[arg(long)]
        share: String,
        #[arg(long)]
        share_index: u8,
    },
    /// Owner side: cancel a pending request.
    Cancel {
        #[arg(long)]
        request: String,
    },
    /// Finishing device: combine approvals, unwrap the AK, print the proof.
    #[allow(clippy::too_many_arguments)]
    Finish {
        #[arg(long)]
        request: String,
        #[arg(long)]
        envelope: String,
        #[arg(long)]
        bundle: String,
        /// Approval blobs as hex CBOR (repeatable, at least 2).
        #[arg(long)]
        approvals: Vec<String>,
        #[arg(long)]
        request_seed: String,
        #[arg(long)]
        policy: String,
        /// Guardian KT entries as hex CBOR, comma-separated.
        #[arg(long)]
        kt_entries: String,
    },
}

#[derive(Debug, Subcommand)]
enum EmergencyAction {
    /// Pre-wrap a vault key for a contact (SPEC §10.4, D-1205).
    Grant {
        #[arg(long)]
        contact_entry: String,
        #[arg(long)]
        vault: String,
        #[arg(long, default_value_t = 7)]
        wait_days: u64,
    },
    List,
    Revoke {
        #[arg(long)]
        grant: String,
    },
    /// Contact side: open the time-locked request.
    Request {
        #[arg(long)]
        grant: String,
    },
    /// Owner side: reject a pending emergency request.
    Reject {
        #[arg(long)]
        request: String,
    },
    Status,
}

fn main() {
    let cli = Cli::parse();
    if let Err(err) = run(cli) {
        // {err:#} prints the whole anyhow chain ("open store: the vault
        // file is missing"), not just the outermost context — error texts
        // must say what actually happened.
        eprintln!("error: {err:#}");
        std::process::exit(1);
    }
}

fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Command::Init {
            relay,
            folder,
            password_stdin,
        } => commands::init::run(relay, folder, password_stdin),
        Command::Login => commands::login::run(),
        Command::Unlock { password_stdin } => commands::unlock::run(password_stdin),
        Command::Lock => commands::lock::run(),
        Command::Status => commands::status::run(),
        Command::Sync => commands::sync::run(),
        Command::List { vault } => commands::list::run(vault),
        Command::Get {
            query,
            field,
            print,
            password_stdin,
        } => commands::get::run(query, field, print, password_stdin),
        Command::Add { kind } => match kind {
            AddKind::Login {
                title,
                username,
                url,
                password_stdin,
            } => commands::add_login::run_with(commands::add_login::AddLoginArgs {
                title,
                username,
                url,
                password_stdin,
            }),
        },
        Command::Edit { query } => commands::edit::run(query),
        Command::Rm { query } => commands::rm::run(query),
        Command::Generate {
            length,
            symbols,
            no_symbols,
        } => commands::generate::run(length, symbols, no_symbols),
        Command::Totp { query } => commands::totp::run(query),
        Command::Import { format, file } => commands::import::run(format, file),
        Command::Export {
            format,
            file,
            i_understand_this_is_plaintext,
        } => commands::export::run(format, file, i_understand_this_is_plaintext),
        Command::Health => commands::health::run(),
        Command::Devices { action } => match action {
            DeviceAction::List => commands::devices::list(),
            DeviceAction::Revoke { device } => commands::devices::revoke(device),
        },
        Command::Share { action } => match action {
            ShareAction::Invite { vault, role } => commands::share::invite(vault, role),
            ShareAction::Accept { link, code } => commands::share::accept(link, code),
            ShareAction::Verify {
                link,
                code,
                acceptance,
            } => commands::share::verify(link, code, acceptance),
            ShareAction::SafetyCode { with } => commands::share::safety_code_with(with),
            ShareAction::List { vault } => commands::share::list(vault),
            ShareAction::Add {
                vault,
                member,
                role,
                member_fingerprint,
            } => commands::share::add(vault, member, role, member_fingerprint),
            ShareAction::Remove {
                vault,
                member,
                wrap,
            } => commands::share::remove(vault, member, wrap),
        },
        Command::Recovery { action } => match action {
            RecoveryAction::Kit { out } => commands::recovery::kit(out),
            RecoveryAction::GuardiansSet {
                entry,
                window_hours,
            } => commands::recovery::guardians_set(entry, window_hours),
            RecoveryAction::Status => commands::recovery::status(),
            RecoveryAction::Request {
                account,
                device,
                epoch,
                out,
            } => commands::recovery::request(account, device, epoch, out),
            RecoveryAction::Approve {
                request,
                code,
                share,
                share_index,
            } => commands::recovery::approve(request, code, share, share_index),
            RecoveryAction::Cancel { request } => commands::recovery::cancel(request),
            RecoveryAction::Finish {
                request,
                envelope,
                bundle,
                approvals,
                request_seed,
                policy,
                kt_entries,
            } => commands::recovery::finish(
                request,
                envelope,
                bundle,
                approvals,
                request_seed,
                policy,
                kt_entries,
            ),
        },
        Command::Emergency { action } => match action {
            EmergencyAction::Grant {
                contact_entry,
                vault,
                wait_days,
            } => commands::emergency::grant(contact_entry, vault, wait_days),
            EmergencyAction::List => commands::emergency::list(),
            EmergencyAction::Revoke { grant } => commands::emergency::revoke(grant),
            EmergencyAction::Request { grant } => commands::emergency::request(grant),
            EmergencyAction::Reject { request } => commands::emergency::reject(request),
            EmergencyAction::Status => commands::emergency::status(),
        },
        Command::Config => commands::config::run(),
        Command::ClearClipboard => commands::clear_clipboard::run(),
    }
}
