package dev.rusp.app

import android.app.Notification
import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder

/**
 * Keeps Rusp in the foreground while a transfer runs, so Android doesn't
 * suspend it when the user switches apps or the screen turns off.
 *
 * All the logic is in Rust (src-tauri/src/android.rs): it builds the
 * notification, passes it in the start intent, updates it in place and stops
 * the service. Android only needs a declared class to run it as a service.
 */
class TransferService : Service() {
  override fun onBind(intent: Intent?): IBinder? = null

  override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
    val notification = intent?.notification()
    if (intent?.action == ACTION_STOP || notification == null) {
      stopForeground(STOP_FOREGROUND_REMOVE)
      // Only stops if no newer start is queued behind this one.
      stopSelf(startId)
    } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
      startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC)
    } else {
      startForeground(NOTIFICATION_ID, notification)
    }
    return START_NOT_STICKY
  }

  /** Android 15+ allows data sync services 6 hours a day; past that the transfer carries on unprotected. */
  override fun onTimeout(startId: Int, fgsType: Int) {
    stopForeground(STOP_FOREGROUND_REMOVE)
    stopSelf()
  }

  @Suppress("DEPRECATION")
  private fun Intent.notification(): Notification? =
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
      getParcelableExtra(EXTRA_NOTIFICATION, Notification::class.java)
    } else {
      getParcelableExtra(EXTRA_NOTIFICATION)
    }

  // These must match android.rs.
  private companion object {
    const val NOTIFICATION_ID = 1
    const val EXTRA_NOTIFICATION = "notification"
    const val ACTION_STOP = "dev.rusp.app.STOP"
  }
}
