//! What a platform's Bluetooth LE radio does for Nearby.

use std::fmt;
use std::sync::Arc;

use tokio::sync::mpsc;

use crate::direct::{BoxFut, Perm};
use crate::error::Result;

/// The platform's Bluetooth LE radio. It only sends and hears adverts; what
/// they mean is decided in [`super::bluetooth`].
///
/// - [`advertise`](Self::advertise) and [`scan`](Self::scan) return at once.
///   A radio that is off or lacks the permission fails them with a short
///   reason ("Bluetooth is off").
/// - Adverts are non-connectable manufacturer data under
///   [`COMPANY_ID`](super::advert::COMPANY_ID), without the device name or
///   transmit power, so the data has the whole of a legacy advert.
/// - A scan hears only manufacturer data under that id starting with
///   [`MAGIC`](super::advert::MAGIC), and passes on each advert's data as
///   heard, repeats included.
pub trait Radio: Send + Sync {
    /// Whether the radio can be used now, and why not.
    fn state(&self) -> RadioState;

    /// Advertise `data`, in place of whatever this radio advertised before;
    /// `None` stops advertising.
    fn advertise(&self, data: Option<Vec<u8>>) -> Result<()>;

    /// Why the system stopped the advert [`advertise`](Self::advertise)
    /// started, if it did: it is then advertised again on the next refresh.
    fn advert_stopped(&self) -> Option<String> {
        None
    }

    /// Hear adverts into `heard` until [`stop_scan`](Self::stop_scan), or
    /// until `heard` is closed.
    fn scan(&self, heard: mpsc::UnboundedSender<Vec<u8>>) -> Result<()>;

    fn stop_scan(&self);

    /// Ask the user for the permissions Bluetooth needs.
    fn request_permission(&self) -> BoxFut<'_, Perm> {
        Box::pin(async { Perm::NotNeeded })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RadioState {
    Ready,
    /// The permission to scan and advertise isn't granted yet.
    Permission(Perm),
    /// Off, missing, or unable to advertise; the reason is for people.
    Unavailable(String),
}

/// A [`Radio`] to hand to the Nearby service.
#[derive(Clone)]
pub struct RadioHandle(pub Arc<dyn Radio>);

impl fmt::Debug for RadioHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RadioHandle")
    }
}
