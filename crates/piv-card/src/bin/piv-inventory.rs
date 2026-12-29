//! `piv-inventory`: print what each PIV card in each reader shows without a PIN.
//!
//! Read-only: SELECT and GET DATA, plus VERIFY without data when `--pin-status` is given. It never
//! authenticates with the administration key and never writes. A reader with no PIV application (the
//! Microsoft Virtual Smart Card, for one) is reported and skipped.
//!
//! Usage: `piv-inventory [--reader NAME] [--pin-status]`

use std::process::ExitCode;

use piv_card::inventory::{InventoryError, inventory, pin_status};
use piv_card::reader::{Session, list_readers};

fn main() -> ExitCode {
    let mut reader: Option<String> = None;
    let mut want_pin = false;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--reader" => reader = args.next(),
            "--pin-status" => want_pin = true,
            "--help" | "-h" => {
                println!("usage: piv-inventory [--reader NAME] [--pin-status]");
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("unknown argument {other}; try --help");
                return ExitCode::from(2);
            }
        }
    }
    let readers = match list_readers() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("cannot list readers: {e}");
            return ExitCode::FAILURE;
        }
    };
    if readers.is_empty() {
        eprintln!("no readers found");
        return ExitCode::FAILURE;
    }
    let mut failed = false;
    for name in readers
        .iter()
        .filter(|n| reader.as_ref().is_none_or(|want| n.contains(want.as_str())))
    {
        println!("== {name}");
        let mut session = match Session::connect(name) {
            Ok(s) => s,
            Err(e) => {
                println!("no card to read: {e}");
                continue;
            }
        };
        let mut transport = session.transport();
        match inventory(&mut transport) {
            Ok(inv) => print!("{inv}"),
            Err(InventoryError::NoPivApplication(sw)) => {
                println!("not a PIV card or no PIV application ({:04X})", sw.0);
                continue;
            }
            Err(e) => {
                println!("failed: {e}");
                failed = true;
                continue;
            }
        }
        if want_pin {
            match pin_status(&mut transport) {
                Ok(p) => println!("PIN: {p:?}"),
                Err(e) => {
                    println!("PIN status failed: {e}");
                    failed = true;
                }
            }
        }
    }
    if failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}
