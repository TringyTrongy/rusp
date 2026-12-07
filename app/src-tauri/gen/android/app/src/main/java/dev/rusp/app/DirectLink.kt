package dev.rusp.app

import android.annotation.SuppressLint
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattServer
import android.bluetooth.BluetoothGattServerCallback
import android.bluetooth.BluetoothProfile
import android.bluetooth.le.AdvertiseCallback
import android.bluetooth.le.AdvertiseSettings
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanResult
import android.net.wifi.p2p.WifiP2pDeviceList
import android.net.wifi.p2p.WifiP2pGroup
import android.net.wifi.p2p.WifiP2pManager
import android.os.Build
import java.util.UUID

/**
 * Listeners for the Wi-Fi Direct calls behind direct links, and for the
 * Bluetooth LE radio Nearby finds devices with.
 *
 * WifiP2pManager and the Bluetooth LE scanner, advertiser and GATT server
 * answer only through listener classes, which JNI can't implement, so each
 * of these hands its callbacks to Rust (src-tauri/src/direct_android.rs and
 * ble_android.rs), the Wi-Fi Direct ones with the token Rust made them with.
 * All the logic is in Rust, but for answering GATT writes and holding the
 * links they come over.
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

  /** An advert a PC that can't advertise wrote to this phone; false if it was turned down. */
  @JvmStatic external fun onWritten(data: ByteArray): Boolean

  /** A device connected to the GATT server, or left it, with Android's status; only logged. */
  @JvmStatic external fun onLink(connected: Boolean, status: Int)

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

  /**
   * Answers writes to the [advert] characteristic of the GATT server Rust
   * opens with this, handing each to [onWritten]. A write longer than the
   * link's packets comes in parts, put together here first.
   *
   * The server holds each link a PC has written an advert over. Android
   * may let go of a link no app on the phone holds once it is idle, and the
   * PC writes only every few seconds. Other links, a watch's or another
   * app's, are left alone: every GATT server hears of them.
   */
  @SuppressLint("MissingPermission")
  class BleGatt(private val advert: UUID) : BluetoothGattServerCallback() {
    /** Set by Rust once the server is open. */
    @Volatile var server: BluetoothGattServer? = null
    /** The parts of long writes so far, by device address. */
    private val parts = HashMap<String, ByteArray>()
    /** The devices whose links are held, by address. */
    private val held = HashSet<String>()

    override fun onCharacteristicWriteRequest(
      device: BluetoothDevice?, requestId: Int, characteristic: BluetoothGattCharacteristic?,
      preparedWrite: Boolean, responseNeeded: Boolean, offset: Int, value: ByteArray?,
    ) {
      if (device == null) return
      val ok = characteristic?.uuid == advert && value != null && take(device.address, preparedWrite, offset, value)
      if (ok) hold(device)
      if (responseNeeded) respond(device, requestId, ok, offset, if (preparedWrite) value else null)
    }

    override fun onExecuteWrite(device: BluetoothDevice?, requestId: Int, execute: Boolean) {
      if (device == null) return
      val data = synchronized(parts) { parts.remove(device.address) }
      respond(device, requestId, !execute || (data != null && onWritten(data)), 0, null)
    }

    override fun onConnectionStateChange(device: BluetoothDevice?, status: Int, newState: Int) {
      if (device == null) return
      when (newState) {
        BluetoothProfile.STATE_CONNECTED -> onLink(true, status)
        BluetoothProfile.STATE_DISCONNECTED -> {
          onLink(false, status)
          synchronized(held) { held.remove(device.address) }
          synchronized(parts) { parts.remove(device.address) }
        }
      }
    }

    /** Hold a link that carried an advert, once: holding it may report it connected again. */
    private fun hold(device: BluetoothDevice) {
      if (synchronized(held) { held.add(device.address) }) runCatching { server?.connect(device, false) }
    }

    /** A whole write goes to Rust; a part of a long one is kept until it is done. */
    private fun take(address: String, prepared: Boolean, offset: Int, value: ByteArray): Boolean =
      if (prepared) part(address, offset, value) else offset == 0 && onWritten(value)

    /** Keep a part of a long write; false if it doesn't follow on, or makes it too long. */
    private fun part(address: String, offset: Int, value: ByteArray): Boolean = synchronized(parts) {
      val sofar = parts[address] ?: ByteArray(0)
      // 512: the longest value GATT allows.
      if (offset != sofar.size || sofar.size + value.size > 512) {
        parts.remove(address)
        false
      } else {
        parts[address] = sofar + value
        true
      }
    }

    private fun respond(device: BluetoothDevice, requestId: Int, ok: Boolean, offset: Int, value: ByteArray?) {
      val status = if (ok) BluetoothGatt.GATT_SUCCESS else BluetoothGatt.GATT_FAILURE
      server?.sendResponse(device, requestId, status, offset, value)
    }
  }
}
