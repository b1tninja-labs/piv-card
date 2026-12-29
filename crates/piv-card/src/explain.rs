//! Plain-language meaning of a status word for the PIV command that returned it.
//!
//! The words and their per-command tables are `piv-model`'s (SP 800-73-5 Part 1 §5.6 Table 7; Part 2 §3.1 to
//! §3.3). This module adds only wording and one rule: a word that Table 7 lists but Part 2 does not list for the
//! command, or a word Table 7 does not list at all, is said to be so, not given a meaning. Cards and drivers
//! (`OpenSC`, a minidriver) return values the standard does not define; naming them from memory would invent a
//! source.

use piv_model::{Command, StatusKind, StatusWord};

/// How well the standard covers a status word for a command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Coverage {
    /// Part 2 lists this word in the command's response table.
    ListedForCommand,
    /// Table 7 has the word, but Part 2 does not list it for this command.
    ListedOnlyInTable7,
    /// Table 7 does not have the word: card or vendor specific.
    NotInStandard,
}

/// A status word explained for one command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Explanation {
    /// The word.
    pub word: StatusWord,
    /// Its classification in Table 7.
    pub kind: StatusKind,
    /// How well the standard covers it for the command.
    pub coverage: Coverage,
    /// The wording.
    pub text: String,
}

/// Explains `word` as the answer to `command`.
#[must_use]
pub fn explain(command: Command, word: StatusWord) -> Explanation {
    let kind = word.kind();
    let coverage = if kind == StatusKind::Other {
        Coverage::NotInStandard
    } else if command.allows(word) {
        Coverage::ListedForCommand
    } else {
        Coverage::ListedOnlyInTable7
    };
    let meaning = meaning(command, kind);
    let text = match coverage {
        Coverage::ListedForCommand => meaning,
        Coverage::ListedOnlyInTable7 => format!(
            "{meaning} (SP 800-73-5 Part 2 does not list this word for {command:?}; the card or its driver is going beyond the table)"
        ),
        Coverage::NotInStandard => format!(
            "{:04X} is not in SP 800-73-5 Part 1 Table 7: card or vendor specific, check the card's documentation",
            word.0
        ),
    };
    Explanation {
        word,
        kind,
        coverage,
        text,
    }
}

fn meaning(command: Command, kind: StatusKind) -> String {
    match kind {
        StatusKind::Success => "success".into(),
        StatusKind::MoreData(n) => format!("success, {n} more byte(s) to fetch with GET RESPONSE"),
        StatusKind::VerificationFailed => "verification failed, with no count of tries left".into(),
        StatusKind::RetriesLeft(n) => {
            format!("verification failed, {n} further try/tries allowed")
        }
        StatusKind::SecureMessagingNotSupported => "secure messaging not supported".into(),
        StatusKind::SecurityStatusNotSatisfied => {
            "security status not satisfied: a PIN or other authentication is needed first".into()
        }
        StatusKind::AuthenticationMethodBlocked => {
            "authentication method blocked (no tries left)".into()
        }
        StatusKind::SmDataObjectsMissing => "expected secure messaging objects are missing".into(),
        StatusKind::SmDataObjectsIncorrect => "secure messaging objects are incorrect".into(),
        StatusKind::IncorrectCommandData => "incorrect parameter in the command data".into(),
        StatusKind::FunctionNotSupported => "function not supported".into(),
        // One word, two meanings: after SELECT it is the application, after GET DATA the object.
        StatusKind::NotFound => match command {
            Command::Select => "PIV application not found".into(),
            _ => "data object not found".into(),
        },
        StatusKind::NotEnoughMemory => "not enough memory".into(),
        StatusKind::IncorrectP1P2 => "incorrect parameter in P1 or P2".into(),
        StatusKind::ReferencedDataNotFound => "referenced data (key reference) not found".into(),
        StatusKind::Other => String::new(),
        _ => "status word not described by this crate".into(),
    }
}
