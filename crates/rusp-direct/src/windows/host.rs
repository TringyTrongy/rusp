//! Hosting a [`HostKind::WinGroup`](rusp_core::direct::HostKind::WinGroup):
//! the PC as autonomous Wi-Fi Direct group owner, which a phone pairs with
//! by push button and joins without a dialog on either side.
//!
//! The phone's connect arrives as a request on a
//! `WiFiDirectConnectionListener`. It is paired in-app (custom pairing,
//! confirm only, accepted here) and connected with
//! `WiFiDirectDevice::FromIdAsync`, and every device object is kept until
//! the group comes down: WLAN AutoConfig drops a client whose device object
//! is gone. Requests are only taken while a group is up for a transfer.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rusp_core::direct::{Band, BoxFut, HostedLink, LinkCredentials, LinkInfo, Owner};
use rusp_core::{Error, Result};
use tokio::sync::mpsc;
use tokio::task::AbortHandle;
use tokio::time::{Instant, sleep, timeout};
use windows::Devices::Enumeration::{
    DeviceInformationCustomPairing, DeviceInformationPairing, DevicePairingKinds,
    DevicePairingProtectionLevel, DevicePairingRequestedEventArgs, IDevicePairingSettings,
};
use windows::Devices::WiFiDirect::*;
use windows::Foundation::TypedEventHandler;
use windows::Security::Credentials::PasswordCredential;
use windows::Win32::Foundation::ERROR_TIMEOUT;
use windows::Win32::System::SystemInformation::{ComputerNameNetBIOS, GetComputerNameExW};
use windows::core::{HSTRING, Interface, PWSTR, Ref, RuntimeType};
use windows_future::IAsyncOperation;

use super::adapters;
use super::{KIND, station_guids};

/// How long the group has to start and get its address, a little under
/// the engine's limit so the reason is this one.
const UP_LIMIT: Duration = Duration::from_secs(12);
const POLL: Duration = Duration::from_millis(250);
/// Pairing took about 3.6 s the first time on hardware, and connecting a
/// paired device about 1.5 s.
const PAIR_LIMIT: Duration = Duration::from_secs(15);
const CONNECT_LIMIT: Duration = Duration::from_secs(15);
const NOT_STARTED: &str = "Wi-Fi Direct didn't start on this PC";

pub(super) fn host(creds: LinkCredentials) -> BoxFut<'static, Result<Box<dyn HostedLink>>> {
    Box::pin(async move {
        let group = Group::start(&creds).map_err(failed)?;
        Ok(Box::new(group.until_up().await?) as Box<dyn HostedLink>)
    })
}

/// A group this PC is hosting. Dropping it takes the group down.
struct Group {
    publisher: WiFiDirectAdvertisementPublisher,
    status_token: i64,
    /// Why the publisher stopped, from its last status change.
    error: Arc<Mutex<Option<WiFiDirectError>>>,
    listener: WiFiDirectConnectionListener,
    request_token: i64,
    accept: AbortHandle,
    devices: Arc<Mutex<Vec<WiFiDirectDevice>>>,
    stations: Vec<String>,
    before: Vec<adapters::Adapter>,
    local: Ipv4Addr,
    owner: Owner,
    closed: bool,
}

impl Group {
    fn start(creds: &LinkCredentials) -> windows::core::Result<Group> {
        let stations = station_guids();
        let before = adapters::adapters();
        let publisher = WiFiDirectAdvertisementPublisher::new()?;
        let ad = publisher.Advertisement()?;
        ad.SetIsAutonomousGroupOwnerEnabled(true)?;
        // Phones find the PC in peer discovery while it listens.
        ad.SetListenStateDiscoverability(
            WiFiDirectAdvertisementListenStateDiscoverability::Normal,
        )?;
        // Pairing doesn't need these, but they name the group and keep it
        // to the joiner.
        let legacy = ad.LegacySettings()?;
        legacy.SetIsEnabled(true)?;
        legacy.SetSsid(&HSTRING::from(creds.ssid.as_str()))?;
        let passphrase = PasswordCredential::new()?;
        passphrase.SetPassword(&HSTRING::from(creds.passphrase.expose()))?;
        legacy.SetPassphrase(&passphrase)?;

        let error = Arc::<Mutex<Option<WiFiDirectError>>>::default();
        let seen = Arc::clone(&error);
        let status_token = publisher.StatusChanged(&TypedEventHandler::new(
            move |_: Ref<WiFiDirectAdvertisementPublisher>,
                  args: Ref<WiFiDirectAdvertisementPublisherStatusChangedEventArgs>| {
                let args = args.ok()?;
                let (status, error) = (args.Status()?, args.Error()?);
                tracing::debug!(?status, ?error, "Wi-Fi Direct publisher status changed");
                if status == WiFiDirectAdvertisementPublisherStatus::Aborted {
                    *seen.lock().unwrap() = Some(error);
                }
                Ok(())
            },
        ))?;

        let (requests, incoming) = mpsc::unbounded_channel();
        let listener = WiFiDirectConnectionListener::new()?;
        let request_token = listener.ConnectionRequested(&TypedEventHandler::new(
            move |_: Ref<WiFiDirectConnectionListener>,
                  args: Ref<WiFiDirectConnectionRequestedEventArgs>| {
                tracing::debug!("Wi-Fi Direct connection requested");
                let _ = requests.send(args.ok()?.GetConnectionRequest()?);
                Ok(())
            },
        ))?;
        let devices = Arc::<Mutex<Vec<WiFiDirectDevice>>>::default();
        let accept = tokio::spawn(admit_all(incoming, Arc::clone(&devices))).abort_handle();

        let group = Group {
            publisher,
            status_token,
            error,
            listener,
            request_token,
            accept,
            devices,
            stations,
            before,
            local: Ipv4Addr::UNSPECIFIED,
            owner: Owner::default(),
            closed: false,
        };
        tracing::debug!(ssid = %creds.ssid, "starting the Wi-Fi Direct publisher");
        group.publisher.Start()?;
        Ok(group)
    }

    /// Wait for the publisher to start and the group's adapter to get its
    /// address. `Status` is polled, since no status change comes when Wi-Fi
    /// is turned off.
    async fn until_up(mut self) -> Result<Group> {
        let started = Instant::now();
        let deadline = started + UP_LIMIT;
        let mut last = None;
        loop {
            let status = self.publisher.Status().map_err(failed)?;
            if last != Some(status) {
                tracing::debug!(?status, "Wi-Fi Direct publisher status");
                last = Some(status);
            }
            if status == WiFiDirectAdvertisementPublisherStatus::Started {
                let all = adapters::adapters();
                if let Some((guid, ip)) = adapters::group(&all, &self.stations, &self.before) {
                    self.local = ip;
                    self.owner = Owner {
                        name: computer_name(),
                        addr: adapters::device_address(&all, &self.stations, &guid),
                    };
                    tracing::info!(
                        %ip,
                        owner = ?self.owner,
                        ms = started.elapsed().as_millis() as u64,
                        "Wi-Fi Direct group up"
                    );
                    return Ok(self);
                }
            } else if status == WiFiDirectAdvertisementPublisherStatus::Aborted
                || status == WiFiDirectAdvertisementPublisherStatus::Stopped
            {
                let error = *self.error.lock().unwrap();
                return Err(Error::Input(aborted(error).into()));
            }
            if Instant::now() >= deadline {
                return Err(Error::Input(
                    if status == WiFiDirectAdvertisementPublisherStatus::Started {
                        "Windows didn't give the Wi-Fi Direct network an address"
                    } else {
                        NOT_STARTED
                    }
                    .into(),
                ));
            }
            sleep(POLL).await;
        }
    }

    /// Stop the publisher and let go of every device, once.
    fn shut(&mut self) {
        if std::mem::replace(&mut self.closed, true) {
            return;
        }
        let started = std::time::Instant::now();
        let ms = || started.elapsed().as_millis() as u64;
        self.accept.abort();
        let _ = self.listener.RemoveConnectionRequested(self.request_token);
        let _ = self.publisher.RemoveStatusChanged(self.status_token);
        tracing::debug!(ms = ms(), "stopped taking Wi-Fi Direct connections");
        match self.publisher.Stop() {
            Ok(()) => tracing::debug!(ms = ms(), "stopped the Wi-Fi Direct publisher"),
            Err(e) => tracing::debug!("stopping the Wi-Fi Direct publisher: {e}"),
        }
        let devices: Vec<_> = self.devices.lock().unwrap().drain(..).collect();
        let connected = devices.len();
        for device in devices {
            let _ = device.Close();
        }
        tracing::info!(connected, ms = ms(), "Wi-Fi Direct group down");
    }
}

impl HostedLink for Group {
    fn local_ips(&self) -> Vec<IpAddr> {
        vec![self.local.into()]
    }

    fn peer_ips(&mut self) -> BoxFut<'_, Vec<IpAddr>> {
        let ips = peer_addresses(&self.devices.lock().unwrap());
        Box::pin(async move { ips })
    }

    /// Windows picks the channel and doesn't say which. It shares the one
    /// the PC's Wi-Fi is on, if any.
    fn info(&self) -> LinkInfo {
        LinkInfo {
            kind: KIND.into(),
            band: Band::Auto,
            freq_mhz: None,
        }
    }

    fn owner(&self) -> Option<Owner> {
        Some(self.owner.clone())
    }

    /// Stopping the publisher takes a few hundred milliseconds.
    fn close(mut self: Box<Self>) -> BoxFut<'static, ()> {
        Box::pin(async move {
            let _ = tokio::task::spawn_blocking(move || self.shut()).await;
        })
    }
}

impl Drop for Group {
    fn drop(&mut self) {
        self.shut();
    }
}

/// A WinRT failure while starting the group, as a reason people can read;
/// the error itself only goes to the log.
fn failed(e: windows::core::Error) -> Error {
    tracing::debug!("starting a Wi-Fi Direct group: {e}");
    Error::Input(NOT_STARTED.into())
}

/// What a publisher that stopped on its own was stopped by.
fn aborted(error: Option<WiFiDirectError>) -> &'static str {
    match error {
        Some(WiFiDirectError::RadioNotAvailable) => "Wi-Fi is off",
        Some(WiFiDirectError::ResourceInUse) => {
            "Mobile hotspot or screen projection is using Wi-Fi"
        }
        _ => "Wi-Fi Direct stopped on this PC",
    }
}

/// Take connection requests until the group comes down, keeping each
/// device that connected. The link is one-to-one: once a device is in, only
/// it may connect again. Aborted when the group comes down: whatever
/// pairing or connecting is under way is cancelled then (see [`within`]).
async fn admit_all(
    mut incoming: mpsc::UnboundedReceiver<WiFiDirectConnectionRequest>,
    devices: Arc<Mutex<Vec<WiFiDirectDevice>>>,
) {
    let mut admitted: Option<HSTRING> = None;
    while let Some(request) = incoming.recv().await {
        let request = Closing(request);
        let id = request.0.DeviceInformation().and_then(|i| i.Id()).ok();
        if admitted.is_some() && id != admitted {
            tracing::debug!("refused a second Wi-Fi Direct device");
            continue;
        }
        match admit(&request.0).await {
            Ok(device) => {
                if admitted.is_none() {
                    admitted = id;
                }
                devices.lock().unwrap().push(device);
            }
            Err(e) => tracing::debug!("a Wi-Fi Direct device couldn't connect: {e}"),
        }
    }
}

/// A connection request, closed once it is dealt with or given up on.
struct Closing(WiFiDirectConnectionRequest);

impl Drop for Closing {
    fn drop(&mut self) {
        let _ = self.0.Close();
    }
}

async fn admit(request: &WiFiDirectConnectionRequest) -> windows::core::Result<WiFiDirectDevice> {
    let info = request.DeviceInformation()?;
    let id = info.Id()?;
    let pairing = info.Pairing()?;
    let paired = pairing.IsPaired()?;
    tracing::debug!(
        name = %info.Name().unwrap_or_default(),
        %id,
        paired,
        "Wi-Fi Direct connection request"
    );
    if !paired {
        pair(&pairing).await?;
    }
    match connect(&id).await {
        Err(e) if paired => {
            // A pairing left from a session where the two had the other
            // roles, or from an attempt cancelled halfway: start it over.
            tracing::debug!("connecting a paired Wi-Fi Direct device failed ({e}); pairing again");
            let _ = within(PAIR_LIMIT, pairing.UnpairAsync()?).await;
            pair(&pairing).await?;
            connect(&id).await
        }
        connected => connected,
    }
}

/// Connect the device `id`, once it is paired.
async fn connect(id: &HSTRING) -> windows::core::Result<WiFiDirectDevice> {
    let started = std::time::Instant::now();
    let connected = within(CONNECT_LIMIT, WiFiDirectDevice::FromIdAsync(id)?).await;
    let ms = started.elapsed().as_millis() as u64;
    match &connected {
        Ok(device) => tracing::debug!(
            ms,
            status = ?device.ConnectionStatus().ok(),
            "FromIdAsync connected the Wi-Fi Direct device"
        ),
        Err(e) => tracing::debug!(ms, "FromIdAsync failed: {e}"),
    }
    connected
}

/// Pair as group owner, accepting the confirmation here instead of asking
/// anyone. Its result doesn't decide anything: a device paired before can
/// report a failure and still connect.
async fn pair(pairing: &DeviceInformationPairing) -> windows::core::Result<()> {
    let custom = pairing.Custom()?;
    let token = custom.PairingRequested(&TypedEventHandler::new(
        |_: Ref<DeviceInformationCustomPairing>, args: Ref<DevicePairingRequestedEventArgs>| {
            args.ok()?.Accept()
        },
    ))?;
    // Removed however pairing ends, the group coming down included.
    let _handler = Unregister(|| {
        let _ = custom.RemovePairingRequested(token);
    });
    let paired = WiFiDirectConnectionParameters::new().and_then(|params| {
        params.SetGroupOwnerIntent(15)?;
        let settings: IDevicePairingSettings = params.cast()?;
        custom.PairWithProtectionLevelAndSettingsAsync(
            DevicePairingKinds::ConfirmOnly,
            DevicePairingProtectionLevel::Default,
            &settings,
        )
    });
    let result = match paired {
        Ok(op) => within(PAIR_LIMIT, op).await,
        Err(e) => Err(e),
    };
    match result.and_then(|r| r.Status()) {
        Ok(status) => tracing::debug!(?status, "Wi-Fi Direct pairing"),
        Err(e) => tracing::debug!("Wi-Fi Direct pairing failed: {e}"),
    }
    Ok(())
}

/// Runs its closure when dropped.
struct Unregister<F: FnMut()>(F);

impl<F: FnMut()> Drop for Unregister<F> {
    fn drop(&mut self) {
        (self.0)();
    }
}

/// Await a WinRT operation for at most `limit`. It is cancelled after
/// that, or when the wait is dropped first, as when the group comes down
/// in the middle of pairing: left running, it could leave the device half
/// paired.
async fn within<T: RuntimeType + 'static>(
    limit: Duration,
    op: IAsyncOperation<T>,
) -> windows::core::Result<T> {
    let mut pending = Pending(&op, true);
    match timeout(limit, op.clone()).await {
        Ok(result) => {
            pending.1 = false;
            result
        }
        Err(_) => Err(windows::core::Error::from_hresult(
            ERROR_TIMEOUT.to_hresult(),
        )),
    }
}

/// A WinRT operation, cancelled when dropped while it still runs.
struct Pending<'a, T: RuntimeType + 'static>(&'a IAsyncOperation<T>, bool);

impl<T: RuntimeType + 'static> Drop for Pending<'_, T> {
    fn drop(&mut self) {
        if self.1 {
            let _ = self.0.Cancel();
        }
    }
}

/// The IPv4 addresses the connected devices have on the group.
fn peer_addresses(devices: &[WiFiDirectDevice]) -> Vec<IpAddr> {
    let mut ips = Vec::new();
    for pairs in devices
        .iter()
        .filter_map(|d| d.GetConnectionEndpointPairs().ok())
    {
        for pair in pairs {
            let ip = pair
                .RemoteHostName()
                .and_then(|h| h.CanonicalName())
                .ok()
                .and_then(|name| name.to_string().parse::<Ipv4Addr>().ok());
            if let Some(ip) = ip.map(IpAddr::V4)
                && !ips.contains(&ip)
            {
                ips.push(ip);
            }
        }
    }
    tracing::debug!(devices = devices.len(), ?ips, "Wi-Fi Direct endpoint pairs");
    ips
}

/// The name Windows gives the PC in Wi-Fi Direct peer discovery: its
/// NetBIOS computer name, like `ZEPHDOWS`.
fn computer_name() -> String {
    let mut buf = [0u16; 64];
    let mut len = buf.len() as u32;
    // SAFETY: `len` is the buffer's size in characters, and Windows writes
    // at most that many.
    let ok =
        unsafe { GetComputerNameExW(ComputerNameNetBIOS, Some(PWSTR(buf.as_mut_ptr())), &mut len) };
    match ok {
        Ok(()) => String::from_utf16_lossy(&buf[..(len as usize).min(buf.len())]),
        Err(_) => std::env::var("COMPUTERNAME").unwrap_or_default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stopped_publishers_say_why() {
        assert_eq!(
            aborted(Some(WiFiDirectError::RadioNotAvailable)),
            "Wi-Fi is off"
        );
        assert_eq!(
            aborted(Some(WiFiDirectError::ResourceInUse)),
            "Mobile hotspot or screen projection is using Wi-Fi"
        );
        assert_eq!(aborted(None), "Wi-Fi Direct stopped on this PC");
    }

    #[test]
    fn the_computer_name_is_the_netbios_one() {
        let name = computer_name();
        // NetBIOS names are at most 15 characters. Their case varies (CI
        // machines have lowercase ones); phones match them ignoring case.
        assert!(!name.is_empty() && name.len() <= 15, "{name:?}");
    }
}
