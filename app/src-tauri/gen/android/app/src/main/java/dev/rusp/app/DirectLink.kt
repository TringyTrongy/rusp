package dev.rusp.app

import android.bluetooth.le.AdvertiseCallback
import android.bluetooth.le.AdvertiseSettings
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanResult
import android.net.wifi.p2p.WifiP2pDeviceList
import android.net.wifi.p2p.WifiP2pGroup
import android.net.wifi.p2p.WifiP2pManager
import android.os.Build

/**
 * Listeners for the Wi-Fi Direct calls behind direct links, and for the
 * Bluetooth LE radio Nearby finds devices with.
 *
 * WifiP2pManager and the Bluetooth LE scanner and advertiser answer only
 * through listener classes, which JNI can't implement, so each of these
 * hands its callbacks to Rust (src-tauri/src/direct_android.rs and
 * ble_android.rs), the Wi-Fi Direct ones with the token Rust made them with.
 * All the logic is in Rust.
 */
object DirectLink {
  @JvmStatic external fun onEvent(token: Long, kind: Int, code: Int, a: String?, b: String?)

  // The kinds and codes must match direct_android.rs.

  /** Kind 1: accepted (-1), or why not (0 error, 1 unsupported, 2 busy). */
  class Action(private val token: Long) : WifiP2pManager.ActionListener {
    override fun onSuccess() = onEvent(token, 1, -1, null, null)
    override fun onFailure(reason: Int) = onEvent(token, 1, reason, null, null)
  }

  /** Kind 2: the group's frequency in MHz (0 unknown), network name and interface; no name without a group. */
  class Group(private val token: Long) : WifiP2pManager.GroupInfoListener {
    override fun onGroupInfoAvailable(group: WifiP2pGroup?) = onEvent(
      token, 2,
      if (group != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) group.frequency else 0,
      group?.networkName, group?.`interface`,
    )
  }

  /** Kind 3: one call per peer (code = status, a = name, b = device address), then code -2. */
  class Peers(private val token: Long) : WifiP2pManager.PeerListListener {
    override fun onPeersAvailable(peers: WifiP2pDeviceList?) {
      peers?.deviceList?.forEach { onEvent(token, 3, it.status, it.deviceName, it.deviceAddress) }
      onEvent(token, 3, -2, null, null)
    }
  }

  /** Kind 4: the Wi-Fi Direct framework went away, and the channel with it. */
  class Lost(private val token: Long) : WifiP2pManager.ChannelListener {
    override fun onChannelDisconnected() = onEvent(token, 4, 0, null, null)
  }

  // Bluetooth LE, for Nearby: one scan and one advert at a time.

  /** An advert's manufacturer data under [company], as heard. */
  @JvmStatic external fun onHeard(data: ByteArray)

  /** Kind 1: scanning failed; kind 2: advertising failed. The code is Android's. */
  @JvmStatic external fun onRadioFailed(kind: Int, code: Int)

  class BleScan(private val company: Int) : ScanCallback() {
    override fun onScanResult(callbackType: Int, result: ScanResult?) = hear(result)
    override fun onBatchScanResults(results: MutableList<ScanResult>?) {
      results?.forEach { hear(it) }
    }
    override fun onScanFailed(errorCode: Int) = onRadioFailed(1, errorCode)
    private fun hear(result: ScanResult?) {
      result?.scanRecord?.getManufacturerSpecificData(company)?.let { onHeard(it) }
    }
  }

  class BleAdvertise : AdvertiseCallback() {
    override fun onStartSuccess(settingsInEffect: AdvertiseSettings?) {}
    override fun onStartFailure(errorCode: Int) = onRadioFailed(2, errorCode)
  }
}
