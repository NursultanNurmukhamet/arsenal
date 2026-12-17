//! Прикладной слой Arsenal: сессия, журнал, SSH, Ansible, доступ ИИ. Описание методов в docs/api.md.
#![recursion_limit = "256"]

mod agents;
pub mod app;
pub mod askpass;
pub mod audit;
pub mod browser;
mod entries;
pub mod error;
pub mod health;
pub mod host;
pub mod inventory;
mod mcp;
pub mod policy;
pub mod sealed;
pub mod service;
pub mod settings;
pub mod ssh;
mod sshops;
pub mod sync;
pub mod transfer;
pub mod vpn;
pub mod webauth;

pub use app::{App, Caller};
pub use error::{ApiError, Result};
pub use host::{Host, Terminal};
