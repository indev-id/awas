//! awas reads SSH and web logs, scores suspicious sources and explains why.
//!
//! The flow is: `tail` or `journal` -> `parse` -> `detect` -> `engine` -> `store` and `notify`.

pub mod ai;
pub mod cli;
pub mod config;
pub mod detect;
pub mod doctor;
pub mod engine;
pub mod http;
pub mod hub;
pub mod ignore;
pub mod journal;
pub mod link;
pub mod net;
pub mod notify;
pub mod parse;
pub mod render;
pub mod rules;
pub mod slack;
pub mod store;
pub mod tail;
pub mod text;
pub mod watch;
