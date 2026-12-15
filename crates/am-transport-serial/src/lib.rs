//! # am-transport-serial
//!
//! Wired transports (UART, CAN, SPI) implementing am-platform Transport.
#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]

// Placeholder: keep declared dependencies linked until real code uses them.
use am_platform as _;
#[cfg(feature = "defmt")]
use defmt as _;
#[cfg(feature = "log")]
use log as _;
#[cfg(feature = "serde")]
use serde as _;

/// UART transport (placeholder).
#[cfg(feature = "uart")]
#[derive(Debug, Default)]
pub struct UartTransport;

/// CAN transport (placeholder).
#[cfg(feature = "can")]
#[derive(Debug, Default)]
pub struct CanTransport;

/// SPI transport (placeholder).
#[cfg(feature = "spi")]
#[derive(Debug, Default)]
pub struct SpiTransport;
