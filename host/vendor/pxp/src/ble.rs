//! BLE scan for the CMHD's advertisement, through BlueZ (bluer). Only service
//! data and the device's address are needed; no GATT connection is made.
//!
//! Local change (phone-passkeys, see host/VENDOR.md): upstream scanned through
//! btleplug, which has two problems on BlueZ that kept phones (iPhones
//! especially) on "Connecting" for tens of seconds to minutes:
//!
//! - btleplug always asks for an interleaved BR/EDR + LE discovery, so the
//!   adapter only listens for LE advertisements part of the time;
//! - the first advertisement from an address BlueZ has not seen arrives as a
//!   new device object, which btleplug reports only as `DeviceDiscovered`,
//!   without its service data, and upstream ignored that event. Many
//!   controllers then filter repeats from that address, so the advertisement
//!   was only noticed when the scan happened to restart.
//!
//! Here the discovery is LE-only, and every device added or changed is read.
use std::collections::HashSet;
use std::pin::Pin;

use ::btleplug::api::{AddressType, BDAddr, PeripheralProperties};
use bluer::{AdapterEvent, DiscoveryFilter, DiscoveryTransport};
use futures::{Stream, StreamExt};
use tracing::{debug, instrument, trace, warn, Level};
use uuid::Uuid;

use crate::error::PxpError;

fn unavailable(e: bluer::Error) -> PxpError {
    warn!(?e, "Bluetooth unavailable");
    PxpError::TransportUnavailable
}

/// A running LE discovery. Dropping it ends the discovery session.
pub(crate) struct Scan {
    _session: bluer::Session,
    adapter: bluer::Adapter,
    events: Pin<Box<dyn Stream<Item = AdapterEvent> + Send>>,
    uuids: Vec<Uuid>,
    seen: HashSet<(bluer::Address, Vec<u8>)>,
}

impl Scan {
    /// Starts an LE-only discovery for devices advertising service data on
    /// any of `uuids`.
    #[instrument(level = Level::DEBUG, skip_all)]
    pub(crate) async fn start(uuids: &[Uuid]) -> Result<Self, PxpError> {
        let session = bluer::Session::new().await.map_err(unavailable)?;
        // TODO(#86): Support multiple adapters.
        let adapter = session.default_adapter().await.map_err(unavailable)?;
        let filter = DiscoveryFilter {
            transport: DiscoveryTransport::Le,
            ..Default::default()
        };
        if let Err(e) = adapter.set_discovery_filter(filter).await {
            // Only fails when this process already has a discovery running.
            warn!(?e, "Could not set an LE-only discovery filter");
        }
        let events = adapter
            .discover_devices_with_changes()
            .await
            .map_err(unavailable)?;
        Ok(Self {
            _session: session,
            adapter,
            events: Box::pin(events),
            uuids: uuids.to_vec(),
            seen: HashSet::new(),
        })
    }

    /// The next device whose service data on one of the UUIDs is new: devices
    /// BlueZ already knows come first, then ones added or changed while
    /// scanning. `None` once the discovery ends.
    pub(crate) async fn next(&mut self) -> Option<(PeripheralProperties, Vec<u8>)> {
        while let Some(event) = self.events.next().await {
            let AdapterEvent::DeviceAdded(addr) = event else {
                continue;
            };
            let Ok(device) = self.adapter.device(addr) else {
                continue;
            };
            let Ok(Some(service_data)) = device.service_data().await else {
                continue;
            };
            let Some(data) = self.uuids.iter().find_map(|uuid| service_data.get(uuid)) else {
                continue;
            };
            // Property changes (RSSI, mostly) repeat the same advertisement.
            if !self.seen.insert((addr, data.clone())) {
                continue;
            }
            trace!(%addr, ?data, "Found service data");
            let address_type = match device.address_type().await {
                Ok(bluer::AddressType::LePublic) => Some(AddressType::Public),
                Ok(bluer::AddressType::LeRandom) => Some(AddressType::Random),
                _ => None,
            };
            let data = data.clone();
            let properties = PeripheralProperties {
                address: BDAddr::from(addr.0),
                address_type,
                rssi: device.rssi().await.ok().flatten(),
                service_data,
                ..Default::default()
            };
            debug!(%addr, len = data.len(), "Found service data for device");
            return Some((properties, data));
        }
        None
    }
}
