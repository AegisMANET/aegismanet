//! # am-storage-flash
//!
//! am-platform Storage implementation over embedded-storage NOR flash.
#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]

// Placeholder: keep declared dependencies linked until real code uses them.
use am_platform as _;
#[cfg(feature = "defmt")]
use defmt as _;
use embedded_storage as _;
#[cfg(feature = "log")]
use log as _;
#[cfg(feature = "serde")]
use serde as _;

/// Flash-backed bundle store (placeholder).
#[derive(Debug, Default)]
pub struct FlashStore;
