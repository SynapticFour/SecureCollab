// SPDX-License-Identifier: Apache-2.0
#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]

pub mod answers;
pub mod board;
pub mod count;
pub mod error;
#[cfg(feature = "holder")]
pub mod holder;
pub mod message;
pub mod plan;
pub mod rules;

pub use answers::{make_upload, Answer, Upload};
pub use board::{Board, Outcome};
pub use count::{publish, GroupCount, Published, Tally};
pub use ed25519_dalek::SigningKey;
pub use error::{Code, Error, Result};
#[cfg(feature = "holder")]
pub use holder::{HolderRound, Identity};
pub use message::{Id, Message};
pub use plan::{Card, Closing, Member, Plan, Question, Round};
