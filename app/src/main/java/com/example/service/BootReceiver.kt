package io.github.i7m7r8.snimesh.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import io.github.i7m7r8.snimesh.SniMeshApp
import io.github.i7m7r8.snimesh.core.AppLogStore
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        if (action != Intent.ACTION_BOOT_COMPLETED && action != Intent.ACTION_MY_PACKAGE_REPLACED) {
            return
        }
        val pending = goAsync()
        CoroutineScope(Dispatchers.IO).launch {
            try {
                val app = context.applicationContext as SniMeshApp
                val settings = app.settingsRepository.settingsFlow.first()
                if (settings.autostartOnBoot) {
                    AppLogStore.info("Boot", "Autostart enabled; launching server service")
                    SniMeshServerService.start(context)
                }
            } catch (e: Exception) {
                AppLogStore.warn("Boot", "Autostart failed: ${e.message}")
            } finally {
                pending.finish()
            }
        }
    }
}
