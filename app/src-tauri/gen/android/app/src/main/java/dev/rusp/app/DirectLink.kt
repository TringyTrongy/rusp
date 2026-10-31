package dev.rusp.app

import android.net.wifi.p2p.WifiP2pDeviceList
import android.net.wifi.p2p.WifiP2pGroup
import android.net.wifi.p2p.WifiP2pManager
import android.os.Build

/**
 * Listeners for the Wi-Fi Direct calls behind direct links.
 *
 * WifiP2pManager answers only through listener interfaces, which JNI can't
 * implement, so each of these hands its callbacks to Rust
 * (src-tauri/src/direct_android.rs) with the token Rust made it with. All
 * the logic is in Rust.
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
}
