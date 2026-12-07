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
/// - Adverts are manufacturer data under
///   [`COMPANY_ID`](super::advert::COMPANY_ID), without the device name or
///   transmit power, so the data has the whole of a legacy advert.
/// - A scan hears only manufacturer data under that id starting with
///   [`MAGIC`](super::advert::MAGIC), and passes on each advert's data as
///   heard, repeats included.
/// - A phone's adverts are connectable, and while it scans or advertises it
///   runs the [`GATT_SERVICE`](super::advert::GATT_SERVICE): what is
///   written to its characteristic is passed on as heard, if
///   [`accept_write`](super::advert::accept_write) takes it.
/// - A radio that can't advertise may write its advert to that
///   characteristic on the devices it hears instead, and say so through
///   [`advert_limited`](Self::advert_limited).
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

    /// Why the advert only reaches some devices, when the radio can't
    /// advertise and writes it to the devices it hears instead: only those
    /// that run the GATT service then find this one. `None` while it
    /// advertises.
    fn advert_limited(&self) -> Option<String> {
        None
    }

    /// Hear adverts into `heard` until [`stop_scan`](Self::stop_scan), or
    /// until `heard` is closed.
    fn scan(&self, heard: mpsc::UnboundedSender<Vec<u8>>) -> Result<()>;

    fn stop_scan(&self);

    /// Whether something waits to hear devices now: the Send screen, or a
    /// send waiting on an answer. Told on each refresh, so a radio that
    /// scans at less than full pace otherwise can change pace then.
    fn listening(&self, _on: bool) {}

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
