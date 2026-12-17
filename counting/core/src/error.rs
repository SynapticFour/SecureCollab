// SPDX-License-Identifier: Apache-2.0
use std::fmt;

/// Why something was refused. Applications show their own text for each code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Code {
    /// Not readable as a message of this version, or a field breaks a limit.
    Malformed,
    /// The signature does not belong to the content and the key.
    Signature,
    /// Signed by someone who has no say in this step.
    WrongSigner,
    /// Belongs to another plan, round or list.
    WrongRound,
    /// The same signer said two different things.
    Contradiction,
    /// Something needed for this step is not there yet.
    Missing,
    /// A proof does not hold.
    Proof,
    /// Not on the list of members, or in another group.
    NotAMember,
    /// More than one upload, or the answers of somebody else.
    Duplicate,
    /// No group is large enough.
    TooFew,
    /// Together with an earlier round, the result would say something about a few members.
    TooSimilar,
    /// This key holder has already helped once and deleted its part.
    Closed,
}

impl Code {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Malformed => "malformed",
            Self::Signature => "signature",
            Self::WrongSigner => "wrong_signer",
            Self::WrongRound => "wrong_round",
            Self::Contradiction => "contradiction",
            Self::Missing => "missing",
            Self::Proof => "proof",
            Self::NotAMember => "not_a_member",
            Self::Duplicate => "duplicate",
            Self::TooFew => "too_few",
            Self::TooSimilar => "too_similar",
            Self::Closed => "closed",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    pub code: Code,
    /// For developers and logs, in English.
    pub detail: String,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code.as_str(), self.detail)
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

pub(crate) fn fail<T>(code: Code, detail: impl Into<String>) -> Result<T> {
    Err(Error { code, detail: detail.into() })
}
