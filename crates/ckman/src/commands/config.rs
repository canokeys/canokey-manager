use super::{describe_drive_error, single_target, with_admin_pin_retry, CliResult};
use canokey::compatibility::{Capability, Support};
use ckman_core::admin::{self, AdminConfiguration, PassSlotState, Sm2Readout};
use ckman_transport::pcsc::Pcsc;

use canokey::SecretBytes;
use clap::{ArgGroup, Subcommand, ValueEnum};
use std::io;
use std::io::{Read as _, Write as _};

#[derive(Subcommand)]
pub enum ConfigCommand {
    /// Turn NFC on or off.
    Nfc {
        /// Desired NFC state.
        state: NfcState,
    },
    /// Reset the device to factory defaults, erasing all applets and PINs.
    ///
    /// Requires a blocked Admin PIN and physical presence. Use --medium usb
    /// for Canary or --medium nfc with a fresh NFC presentation for Air.
    /// --force skips CLI confirmation only; it does not bypass these requirements.
    Reset {
        /// Do not ask for confirmation.
        #[arg(long)]
        force: bool,
    },
    /// Show the current device configuration.
    ///
    /// Firmware before 3.1 requires the Admin PIN to read configuration.
    Info {
        /// CanoKey Admin PIN (required for configuration reads before 3.1).
        #[arg(long, value_name = "PIN", value_parser = super::secret_arg)]
        admin_pin: Option<super::SecretString>,
    },
    /// Turn the LED on or off (device configuration patch).
    Led {
        /// Desired LED state.
        state: NfcState,
    },
    /// Allow or forbid NDEF writes (device configuration patch).
    NdefReadOnly {
        /// Desired read-only state.
        state: NfcState,
    },
    /// Enable or disable the WebUSB landing page (device configuration patch).
    WebusbLanding {
        /// Desired landing-page state.
        state: NfcState,
    },
    /// Manage the PASS touch-to-type slots.
    Pass {
        #[command(subcommand)]
        command: PassCommand,
    },
    /// Read or replace the NDEF message.
    ///
    /// Writes are crash-consistent: a crash or unplug mid-write leaves an
    /// empty message instead of a partially written one.
    Ndef {
        #[command(subcommand)]
        command: NdefCommand,
    },
    /// Manage the keyboard (HID) emulation layout.
    Keyboard {
        #[command(subcommand)]
        command: KeyboardCommand,
    },
    /// Show or change the CTAP SM2 configuration (3.0+).
    Sm2 {
        #[command(subcommand)]
        command: Option<Sm2Command>,
    },
    /// Manage the device Admin PIN.
    AdminPin {
        #[command(subcommand)]
        command: AdminPinCommand,
    },
}

#[derive(Clone, Copy, ValueEnum)]
pub enum NfcState {
    On,
    Off,
}

#[derive(Subcommand)]
pub enum AdminPinCommand {
    /// Change the device Admin PIN (prompts for the current and new PIN).
    Change,
    /// Show the Admin PIN verification state and remaining retries.
    Status,
}

#[derive(Subcommand)]
pub enum Sm2Command {
    /// Set the SM2 COSE curve/algorithm identifiers (3.0+; unspecified
    /// identifiers keep their current values).
    #[command(group(
        ArgGroup::new("patch")
            .args(["curve_id", "algorithm_id"])
            .required(true)
            .multiple(true)
    ))]
    Set {
        /// Replacement COSE curve identifier (defaults to 9 on 3.1.x or -65537 on 4.0.x).
        #[arg(long, allow_negative_numbers = true)]
        curve_id: Option<i32>,
        /// Replacement COSE algorithm identifier (defaults to -54 on 3.1.x or -65537 on 4.0.x).
        #[arg(long, allow_negative_numbers = true)]
        algorithm_id: Option<i32>,
    },
}

#[derive(Subcommand)]
pub enum PassCommand {
    /// Show both PASS slot configurations.
    Info,
    /// Configure a PASS slot.
    Set {
        /// Slot: short-touch or long-touch.
        #[arg(value_enum)]
        slot: PassSlotArg,
        /// Slot type to set.
        #[arg(value_enum)]
        kind: PassKindArg,
        /// HMAC-SHA1 key as 40 hex characters (prompted when omitted).
        #[arg(long, value_parser = super::secret_arg)]
        key: Option<super::SecretString>,
        /// Append Return after typing (static passwords only).
        #[arg(long)]
        enter: bool,
        /// CanoKey Admin PIN (prompted when omitted).
        #[arg(long, value_name = "PIN", value_parser = crate::commands::secret_arg)]
        admin_pin: Option<crate::commands::SecretString>,
    },
}

#[derive(Clone, Copy, ValueEnum)]
pub enum PassSlotArg {
    Short,
    Long,
}

#[derive(Clone, Copy, ValueEnum)]
pub enum PassKindArg {
    Off,
    Static,
    Hmac,
}

#[derive(Subcommand)]
pub enum NdefCommand {
    /// Read the stored NDEF message.
    Read,
    /// Replace the NDEF message with the file contents ('-' for stdin).
    ///
    /// The write is crash-consistent: a crash or unplug mid-write leaves an
    /// empty message rather than a partially written one.
    Write {
        /// File containing the NDEF message ('-' for stdin, empty to clear).
        file: String,
    },
}

#[derive(Subcommand)]
pub enum KeyboardCommand {
    /// Show the configured keyboard layout identifier.
    Layout,
    /// Read the 256-byte keyboard HID map into a file ('-' for stdout).
    ReadKeymap {
        /// File to write the keymap to ('-' for stdout).
        output: String,
    },
    /// Replace the keyboard HID map from a 256-byte file ('-' for stdin).
    WriteKeymap {
        /// Layout identifier this map belongs to.
        #[arg(long)]
        layout: u8,
        /// File containing exactly 256 keymap bytes ('-' for stdin).
        file: String,
    },
    /// Clear the stored keyboard HID map.
    ClearKeymap,
    /// Set the append-return flag (firmware 1.6.2 through 2.x only).
    Return {
        /// Desired append-return state.
        state: NfcState,
    },
}

pub fn run(selection: super::Selection<'_>, command: &ConfigCommand) -> CliResult<()> {
    match command {
        ConfigCommand::Nfc { state } => nfc(selection, matches!(state, NfcState::On)),
        ConfigCommand::Reset { force } => reset(selection, *force),
        ConfigCommand::Info { admin_pin } => info(selection, super::secret_str(admin_pin)),
        ConfigCommand::Led { state } => patch(selection, "LED", |p| {
            p.led_on = Some(matches!(state, NfcState::On));
        }),
        ConfigCommand::NdefReadOnly { state } => patch(selection, "NDEF read-only", |p| {
            p.ndef_read_only = Some(matches!(state, NfcState::On));
        }),
        ConfigCommand::WebusbLanding { state } => patch(selection, "WebUSB landing page", |p| {
            p.webusb_landing = Some(matches!(state, NfcState::On));
        }),
        ConfigCommand::Pass { command } => pass(selection, command),
        ConfigCommand::Ndef { command } => ndef(selection, command),
        ConfigCommand::Keyboard { command } => keyboard(selection, command),
        ConfigCommand::Sm2 { command } => sm2(selection, command),
        ConfigCommand::AdminPin { command } => admin_pin(selection, command),
    }
}

fn admin_pin(selection: super::Selection<'_>, command: &AdminPinCommand) -> CliResult<()> {
    let pcsc = Pcsc::establish()?;
    let mut target = single_target(&pcsc, selection)?;
    match command {
        AdminPinCommand::Change => {
            let current = super::prompt_admin_pin()?;
            let new = super::prompt_password("New Admin PIN: ")?;
            let repeated = super::prompt_password("Repeat the new Admin PIN: ")?;
            if new != repeated {
                return Err("the Admin PINs do not match".into());
            }
            let new = admin::Pin::from_bytes(new.as_bytes()).map_err(|error| format!("{error}"))?;
            admin::change_pin(&target.profile, current, new, &mut |command| {
                target.connection.exchange(command)
            })
            .map_err(|error| describe_drive_error(&error))?;
            println!("Admin PIN has been changed.");
            Ok(())
        }
        AdminPinCommand::Status => {
            let status = admin::pin_status(&target.profile, &mut |command| {
                target.connection.exchange(command)
            })
            .map_err(|error| describe_drive_error(&error))?;
            println!("Admin PIN verified: {}", yes_no(status.verified));
            if let Some(retries) = status.retries_remaining {
                println!("Retries remaining:  {retries}");
            }
            println!("Admin PIN blocked:  {}", yes_no(status.blocked));
            Ok(())
        }
    }
}

fn nfc(selection: super::Selection<'_>, on: bool) -> CliResult<()> {
    let pcsc = Pcsc::establish()?;
    let mut target = single_target(&pcsc, selection)?;
    let new_state = with_admin_pin_retry(None, |pin| {
        admin::set_nfc(&target.profile, on, pin, &mut |command| {
            target.connection.exchange(command)
        })
    })?;
    println!("NFC is now {}.", if new_state { "on" } else { "off" });
    Ok(())
}

fn reset_presence(profile: &canokey::DeviceProfile) -> CliResult<&'static str> {
    use canokey::DeviceKind;
    if profile.capability(Capability::AdminFactoryReset).support != Support::Supported {
        return Err(match profile.kind() {
            DeviceKind::Canary => {
                "Canary factory reset requires a direct USB connection and --medium usb"
            }
            DeviceKind::Air => {
                "Air factory reset requires a fresh NFC presentation and --medium nfc"
            }
            _ => "factory reset unavailable for this firmware or card link",
        }
        .into());
    }
    Ok(if profile.kind() == DeviceKind::Air {
        "Keep the Air on the NFC reader. A fresh, unused NFC power-on confirmation is required."
    } else {
        "Follow the LED prompts and touch the key repeatedly, releasing between touches."
    })
}

fn reset(selection: super::Selection<'_>, force: bool) -> CliResult<()> {
    let pcsc = Pcsc::establish()?;
    let mut target = single_target(&pcsc, selection)?;
    let presence = reset_presence(&target.profile)?;
    if !force {
        eprintln!("This erases ALL data and credentials on the device and cannot be undone.");
        eprintln!("Factory reset only succeeds while the Admin PIN is blocked.");
        print!("Type 'yes' to confirm: ");
        io::stdout().flush()?;
        let mut answer = String::new();
        io::stdin().read_line(&mut answer)?;
        if answer.trim() != "yes" {
            return Err("factory reset aborted".into());
        }
    }
    eprintln!("{presence}");
    admin::factory_reset(&target.profile, &mut |command| {
        target.connection.exchange(command)
    })
    .map_err(|error| describe_factory_reset_error(&error))?;
    println!("Factory reset complete.");
    Ok(())
}

fn describe_factory_reset_error(error: &ckman_core::DriveError<io::Error>) -> String {
    match error {
        ckman_core::DriveError::Protocol(protocol)
            if protocol.phase == canokey::Phase::Command
                && protocol.kind == canokey::ErrorKind::SecurityStatusNotSatisfied =>
        {
            "Factory reset physical-presence confirmation failed or timed out. Present Air again over NFC or follow the USB touch prompts on other models. No PIN authentication is required for factory reset; --force skips only the CLI confirmation.".to_owned()
        }
        ckman_core::DriveError::Protocol(protocol)
            if protocol.phase == canokey::Phase::Command
                && protocol.kind == canokey::ErrorKind::ConditionsNotSatisfied =>
        {
            "Full device reset refused: resetting all applets and PINs requires a blocked Admin PIN and the correct card link (USB for Canary, NFC for Air). --force only skips confirmation.".to_owned()
        }
        _ => describe_drive_error(error),
    }
}

fn info(selection: super::Selection<'_>, admin_pin: Option<&str>) -> CliResult<()> {
    let pin = admin_pin
        .map(|pin| admin::Pin::from_bytes(pin.as_bytes()))
        .transpose()?;
    let pcsc = Pcsc::establish()?;
    let mut target = single_target(&pcsc, selection)?;
    // READ CONFIG sits behind the firmware's Admin-PIN gate on every layout
    // before 3.1. Do not prompt for the Admin PIN from a read-only status
    // command: prompting from a non-interactive runner fails on /dev/tty
    // (ENXIO), which looks like a dropped card.
    match admin::public_configuration_supported(&target.profile).support {
        Support::Unsupported if pin.is_none() => {
            println!(
                "Reading configuration on this firmware requires the Admin PIN; use config info --admin-pin PIN."
            );
            return Ok(());
        }
        Support::Unknown => {
            println!("Unrecognized firmware; configuration not read.");
            return Ok(());
        }
        Support::Supported | Support::Unsupported => {}
    }
    let configuration = admin::read_configuration(&target.profile, pin, &mut |command| {
        target.connection.exchange(command)
    })
    .map_err(|error| describe_drive_error(&error))?;
    match &configuration {
        AdminConfiguration::Modern(config) => {
            let hw = target.profile.capabilities();
            let state = |support, value| {
                if support == Support::Unsupported {
                    "unavailable"
                } else {
                    value
                }
            };
            println!(
                "LED:                  {}",
                state(hw.led, on_off(config.led_on()))
            );
            println!(
                "NDEF:                 {}",
                state(hw.ndef, enabled(config.ndef_enabled()))
            );
            println!(
                "NDEF read-only:       {}",
                state(hw.ndef, yes_no(config.ndef_read_only()))
            );
            println!(
                "WebUSB landing page:  {}",
                state(hw.webusb, on_off(config.webusb_landing()))
            );
            let features = config.features();
            println!("Applet features (raw 0x{features:02x}):");
            for (bit, name) in [
                (0, "PASS"),
                (1, "OpenPGP over CCID"),
                (2, "OpenPGP over NFC"),
                (3, "PIV over CCID"),
                (4, "PIV over NFC"),
                (5, "WebAuthn"),
            ] {
                let value = if hw.feature_mask() & (1 << bit) == 0 {
                    "unavailable"
                } else {
                    on_off(features & (1 << bit) != 0)
                };
                println!("  {name:<18}{value}");
            }
            if features & !0x3f != 0 {
                println!("  (unknown feature bits set: 0x{:02x})", features & !0x3f);
            }
        }
        AdminConfiguration::Legacy(config) => {
            println!("LED:                  {}", on_off(config.led_on()));
            println!("NDEF read-only:       {}", yes_no(config.ndef_read_only()));
            if let Some(value) = config.ndef_enabled() {
                println!("NDEF:                 {}", enabled(value));
            }
            if let Some(value) = config.webusb_landing() {
                println!("WebUSB landing page:  {}", on_off(value));
            }
            if let Some(value) = config.keyboard_interface() {
                println!("Keyboard interface:   {}", on_off(value));
            }
            if let Some(value) = config.keyboard_return() {
                println!("Keyboard return:      {}", on_off(value));
            }
            if let Some(touch) = config.openpgp_touch() {
                println!(
                    "OpenPGP touch:        sig={} dec={} aut={} cache={}s",
                    on_off(touch[0] != 0),
                    on_off(touch[1] != 0),
                    on_off(touch[2] != 0),
                    touch[3]
                );
            }
        }
    }

    // Flash usage shares the configuration read's authentication requirement.
    // Core commit and applet usage require the extended-configuration capability.
    let pin = admin_pin
        .map(|pin| admin::Pin::from_bytes(pin.as_bytes()))
        .transpose()?;
    let usage = admin::flash_usage(&target.profile, pin, &mut |command| {
        target.connection.exchange(command)
    })
    .map_err(|error| describe_drive_error(&error))?;
    println!(
        "Flash usage:          {} / {} KiB",
        usage.used_kib, usage.total_kib
    );
    if target
        .profile
        .capability(Capability::AdminExtendedConfiguration)
        .support
        == Support::Supported
    {
        let commit = admin::core_commit(&target.profile, &mut |command| {
            target.connection.exchange(command)
        })
        .map_err(|error| describe_drive_error(&error))?;
        println!("Core commit:          {}", String::from_utf8_lossy(&commit));
        let usage = admin::applet_usage(&target.profile, &mut |command| {
            target.connection.exchange(command)
        })
        .map_err(|error| describe_drive_error(&error))?;
        const APPLETS: [&str; 8] = [
            "System", "Admin", "OpenPGP", "PIV", "OTP", "WebAuthn", "NFC Tag", "Pass",
        ];
        println!("Applet storage (logical payload):");
        // Like Console, show payload sizes without treating absent optional
        // files/attributes as errors. Keep the physical residual separate.
        for record in usage.iter().filter(|record| record.applet_id != 0) {
            let name = APPLETS
                .get(record.applet_id as usize)
                .copied()
                .unwrap_or("unknown");
            println!("  {name:<10}{} B", record.logical_bytes);
        }
        if let Some(system) = usage.iter().find(|record| record.applet_id == 0) {
            println!("Filesystem overhead/other: {} B", system.logical_bytes);
        }
    }
    Ok(())
}

fn on_off(value: bool) -> &'static str {
    if value {
        "on"
    } else {
        "off"
    }
}

fn enabled(value: bool) -> &'static str {
    if value {
        "enabled"
    } else {
        "disabled"
    }
}

fn yes_no(value: bool) -> &'static str {
    if value {
        "yes"
    } else {
        "no"
    }
}

/// A device configuration patch with the shared Admin-PIN retry: libcanokey
/// reads the current state, writes only fields that differ, and refuses
/// unsafe overwrites when unknown feature bits are present.
fn patch(
    selection: super::Selection<'_>,
    name: &str,
    edit: impl FnOnce(&mut admin::ConfigurationPatch),
) -> CliResult<()> {
    let pcsc = Pcsc::establish()?;
    let mut target = single_target(&pcsc, selection)?;
    let mut patch = admin::ConfigurationPatch::default();
    edit(&mut patch);
    with_admin_pin_retry(None, |pin| {
        admin::configure(&target.profile, patch, pin, &mut |command| {
            target.connection.exchange(command)
        })
    })?;
    println!("{name} updated.");
    Ok(())
}

fn pass_slot_state(state: &PassSlotState) -> String {
    match state {
        PassSlotState::Off => "off".to_string(),
        PassSlotState::Static { append_enter } => {
            format!("static password (append Return: {})", yes_no(*append_enter))
        }
        PassSlotState::HmacSha1 => "HMAC-SHA1 challenge-response".to_string(),
        PassSlotState::Oath { name, append_enter } => {
            format!(
                "OATH credential '{}' (append Return: {})",
                String::from_utf8_lossy(name),
                yes_no(*append_enter)
            )
        }
        // Unknown slot types stay faithfully observable, never collapsed.
        PassSlotState::Unknown(kind) => format!("unknown slot type 0x{kind:02x}"),
    }
}

fn pass_hmac_key(hex: &str) -> CliResult<Vec<u8>> {
    if hex.len() != 40 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("the HMAC-SHA1 key must be 20 bytes (40 hex characters)".into());
    }
    // The ASCII/length check makes both slice boundaries valid.
    (0..40)
        .step_by(2)
        .map(|index| {
            u8::from_str_radix(&hex[index..index + 2], 16)
                .map_err(|_| "the HMAC-SHA1 key must be hex-encoded".into())
        })
        .collect()
}

fn pass(selection: super::Selection<'_>, command: &PassCommand) -> CliResult<()> {
    let supplied_hmac_key = match command {
        PassCommand::Set {
            kind: PassKindArg::Hmac,
            key: Some(key),
            ..
        } => Some(zeroize::Zeroizing::new(pass_hmac_key(key)?)),
        _ => None,
    };
    let pcsc = Pcsc::establish()?;
    let mut target = single_target(&pcsc, selection)?;
    match command {
        PassCommand::Info => {
            let slots = with_admin_pin_retry(None, |pin| {
                admin::pass_slots(&target.profile, pin, &mut |command| {
                    target.connection.exchange(command)
                })
            })?;
            println!("Short touch: {}", pass_slot_state(&slots.short));
            println!("Long touch:  {}", pass_slot_state(&slots.long));
            Ok(())
        }
        PassCommand::Set {
            slot,
            kind,
            enter,
            admin_pin,
            ..
        } => {
            // Prompt for secrets once; the config is rebuilt per attempt
            // because the operation consumes it (it is not Clone).
            let secret = match kind {
                PassKindArg::Off => None,
                PassKindArg::Static => Some(zeroize::Zeroizing::new(
                    super::prompt_password("Enter the static password: ")?
                        .as_bytes()
                        .to_vec(),
                )),
                PassKindArg::Hmac => Some(match supplied_hmac_key {
                    Some(key) => key,
                    None => {
                        let hex = super::prompt_password("Enter the HMAC-SHA1 key (hex): ")?;
                        zeroize::Zeroizing::new(pass_hmac_key(&hex)?)
                    }
                }),
            };
            let build = |secret: &Option<zeroize::Zeroizing<Vec<u8>>>| match kind {
                PassKindArg::Off => admin::PassSlotConfig::Off,
                PassKindArg::Static => admin::PassSlotConfig::Static {
                    password: SecretBytes::new(
                        secret.as_ref().expect("static has a password").to_vec(),
                    ),
                    append_enter: *enter,
                },
                PassKindArg::Hmac => admin::PassSlotConfig::HmacSha1 {
                    key: SecretBytes::new(secret.as_ref().expect("hmac has a key").to_vec()),
                },
            };
            let slot = match slot {
                PassSlotArg::Short => admin::PassSlotId::Short,
                PassSlotArg::Long => admin::PassSlotId::Long,
            };
            let admin_pin = admin_pin
                .as_ref()
                .map(|pin| {
                    admin::Pin::from_bytes(pin.as_bytes()).map_err(|error| format!("{error}"))
                })
                .transpose()?;
            with_admin_pin_retry(admin_pin, |pin| {
                admin::set_pass_slot(&target.profile, slot, build(&secret), pin, &mut |command| {
                    target.connection.exchange(command)
                })
            })?;
            println!("PASS slot updated.");
            Ok(())
        }
    }
}

fn ndef(selection: super::Selection<'_>, command: &NdefCommand) -> CliResult<()> {
    use ckman_core::ndef;
    let pcsc = Pcsc::establish()?;
    let mut target = single_target(&pcsc, selection)?;
    match command {
        NdefCommand::Read => {
            let capability = ndef::read_capability_with_profile(&target.profile, &mut |command| {
                target.connection.exchange(command)
            })
            .map_err(|error| describe_drive_error(&error))?;
            let message = ndef::read_message_with_profile(&target.profile, &mut |command| {
                target.connection.exchange(command)
            })
            .map_err(|error| describe_drive_error(&error))?;
            println!("NDEF message: {} byte(s)", message.len());
            println!("  max message length: {}", capability.max_message_length);
            println!("  read-only:          {}", yes_no(capability.read_only));
            if !message.is_empty() {
                match std::str::from_utf8(&message) {
                    Ok(text) => println!("  content (text):     {text}"),
                    Err(_) => {
                        use std::fmt::Write as _;
                        let hex = message.iter().fold(String::new(), |mut out, byte| {
                            let _ = write!(out, "{byte:02x}");
                            out
                        });
                        println!("  content (hex):      {hex}");
                    }
                }
            }
            Ok(())
        }
        NdefCommand::Write { file } => {
            let message = if file == "-" {
                let mut data = Vec::new();
                io::stdin().read_to_end(&mut data)?;
                data
            } else {
                std::fs::read(file)?
            };
            ndef::write_message_with_profile(&target.profile, &message, &mut |command| {
                target.connection.exchange(command)
            })
            .map_err(|error| describe_drive_error(&error))?;
            println!("NDEF message written ({} byte(s)).", message.len());
            Ok(())
        }
    }
}

fn keyboard(selection: super::Selection<'_>, command: &KeyboardCommand) -> CliResult<()> {
    let pcsc = Pcsc::establish()?;
    let mut target = single_target(&pcsc, selection)?;
    match command {
        KeyboardCommand::Layout => {
            let layout = with_admin_pin_retry(None, |pin| {
                admin::keyboard_layout(&target.profile, pin, &mut |command| {
                    target.connection.exchange(command)
                })
            })?;
            println!("Keyboard layout: {layout}");
            Ok(())
        }
        KeyboardCommand::ReadKeymap { output } => {
            let keymap = with_admin_pin_retry(None, |pin| {
                admin::read_keymap(&target.profile, pin, &mut |command| {
                    target.connection.exchange(command)
                })
            })?;
            if output == "-" {
                super::output::write_stdout(keymap.as_bytes())?;
            } else {
                std::fs::write(output, keymap.as_bytes())?;
            }
            eprintln!("Keymap written to {output}.");
            Ok(())
        }
        KeyboardCommand::WriteKeymap { layout, file } => {
            let bytes = if file == "-" {
                let mut data = Vec::new();
                io::stdin().read_to_end(&mut data)?;
                data
            } else {
                std::fs::read(file)?
            };
            let keymap = admin::KeyboardKeymap::from_bytes(&bytes)
                .map_err(|_| "the keymap file must contain exactly 256 bytes")?;
            with_admin_pin_retry(None, |pin| {
                admin::set_keymap(
                    &target.profile,
                    *layout,
                    keymap.clone(),
                    pin,
                    &mut |command| target.connection.exchange(command),
                )
            })?;
            println!("Keymap written for layout {layout}.");
            Ok(())
        }
        KeyboardCommand::ClearKeymap => {
            with_admin_pin_retry(None, |pin| {
                admin::clear_keymap(&target.profile, pin, &mut |command| {
                    target.connection.exchange(command)
                })
            })?;
            println!("Keymap cleared.");
            Ok(())
        }
        KeyboardCommand::Return { state } => {
            let on = matches!(state, NfcState::On);
            with_admin_pin_retry(None, |pin| {
                admin::set_keyboard_return(&target.profile, on, pin, &mut |command| {
                    target.connection.exchange(command)
                })
            })?;
            println!(
                "Keyboard append-return is now {}.",
                if on { "on" } else { "off" }
            );
            Ok(())
        }
    }
}

fn sm2(selection: super::Selection<'_>, command: &Option<Sm2Command>) -> CliResult<()> {
    let pcsc = Pcsc::establish()?;
    let mut target = single_target(&pcsc, selection)?;
    if let Some(Sm2Command::Set {
        curve_id,
        algorithm_id,
    }) = command
    {
        let patch = admin::Sm2Patch {
            curve_id: *curve_id,
            algorithm_id: *algorithm_id,
        };
        with_admin_pin_retry(None, |pin| {
            admin::configure_sm2(&target.profile, patch, pin, &mut |command| {
                target.connection.exchange(command)
            })
        })?;
        println!("SM2 configuration updated.");
        return Ok(());
    }
    let readout = with_admin_pin_retry(None, |pin| {
        admin::sm2_configuration(&target.profile, pin, &mut |command| {
            target.connection.exchange(command)
        })
    })?;
    match readout {
        Sm2Readout::Typed(config) => {
            println!("SM2 curve:      {}", config.curve_id);
            println!("SM2 algorithm:  {}", config.algorithm_id);
        }
        Sm2Readout::Legacy(config) => {
            println!("SM2 enabled:    {}", yes_no(config.enabled()));
            use std::fmt::Write as _;
            let raw = config.raw()[1..]
                .iter()
                .fold(String::new(), |mut out, byte| {
                    let _ = write!(out, "{byte:02x}");
                    out
                });
            println!("SM2 identifiers (legacy layout, raw): {raw}");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn factory_reset_requires_explicit_card_link_on_canary_and_air() {
        use canokey::{compatibility::DeviceObservations, ConnectionMedium::*};
        for (name, link, prompt) in [("Canary", Usb, "touch"), ("Air", Nfc, "NFC")] {
            let mut obs = DeviceObservations::new(b"4.0.0".to_vec());
            obs.model = Some(name.into());
            let profile = canokey::DeviceProfile::from_observations(obs).unwrap();
            assert!(reset_presence(&profile)
                .unwrap_err()
                .to_string()
                .contains("--medium"));
            let ready = profile.with_medium(link).unwrap();
            assert!(reset_presence(&ready).unwrap().contains(prompt));
            if name == "Canary" {
                assert!(reset_presence(&profile.with_medium(Nfc).unwrap()).is_err());
            }
        }
    }

    #[test]
    fn reset_status_errors_explain_reset_conditions_without_prompting_for_pin() {
        use canokey::compatibility::DeviceObservations;
        let profile =
            canokey::DeviceProfile::from_observations(DeviceObservations::new(b"3.1.0".to_vec()))
                .unwrap();
        for (status, expected) in [
            (
                [0x69, 0x82],
                "physical-presence confirmation failed or timed out",
            ),
            (
                [0x69, 0x85],
                "requires a blocked Admin PIN and the correct card link",
            ),
        ] {
            let mut commands = Vec::new();
            let error = admin::factory_reset(&profile, &mut |command| {
                commands.push(command.to_vec());
                Ok::<_, io::Error>(if commands.len() == 1 {
                    vec![0x90, 0]
                } else {
                    status.to_vec()
                })
            })
            .unwrap_err();
            assert_eq!(
                commands,
                [
                    b"\0\xa4\x04\0\x05\xf0\0\0\0\0".to_vec(),
                    b"\0\x50\0\0\x05RESET".to_vec()
                ]
            );
            let message = describe_factory_reset_error(&error);
            assert!(message.contains(expected), "{message}");
            assert!(
                !message.contains("operation requires authentication"),
                "{message}"
            );
        }
        // A failure selecting the applet must not be described as a failed touch.
        let error = ckman_core::DriveError::Protocol(
            canokey::Error::new(canokey::ErrorKind::SecurityStatusNotSatisfied)
                .at(canokey::Phase::Select),
        );
        assert_eq!(
            describe_factory_reset_error(&error),
            "the operation requires authentication"
        );
    }

    #[test]
    fn nfc_blocked_admin_pin_is_named_and_never_retried() {
        use canokey::compatibility::DeviceObservations;
        let profile =
            canokey::DeviceProfile::from_observations(DeviceObservations::new(b"3.1.0".to_vec()))
                .unwrap();
        let mut calls = 0;
        let error = admin::set_nfc(
            &profile,
            false,
            Some(admin::Pin::from_bytes(b"123456").unwrap()),
            &mut |_| {
                calls += 1;
                Ok::<_, io::Error>(if calls == 1 {
                    vec![0x90, 0]
                } else {
                    vec![0x69, 0x83]
                })
            },
        )
        .unwrap_err();
        assert_eq!(calls, 2, "only SELECT and VERIFY, no NFC mutation or retry");
        assert_eq!(describe_drive_error(&error), "the Admin PIN is blocked");
        assert!(!super::super::needs_admin_pin(&error));
    }

    #[test]
    fn malformed_pass_hmac_arguments_fail_before_device_access() {
        for input in ["a".to_string(), "é".repeat(20), "g".repeat(40)] {
            let command = PassCommand::Set {
                slot: PassSlotArg::Short,
                kind: PassKindArg::Hmac,
                key: Some(super::super::SecretString::new(input)),
                enter: false,
                admin_pin: None,
            };
            let error = pass(crate::commands::Selection::test_reader(), &command).unwrap_err();
            assert!(error.to_string().contains("40 hex characters"));
        }
    }

    #[test]
    fn malformed_pass_hmac_keys_return_errors_without_panicking() {
        for input in [
            "a".to_string(),
            "a".repeat(39),
            "a".repeat(41),
            "é".repeat(20),
            "g".repeat(40),
        ] {
            assert!(pass_hmac_key(&input).is_err());
        }
        assert_eq!(pass_hmac_key(&"AB".repeat(20)).unwrap(), vec![0xab; 20]);
    }
}
