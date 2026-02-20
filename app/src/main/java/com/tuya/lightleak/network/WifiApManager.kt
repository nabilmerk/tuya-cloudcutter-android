package com.tuya.lightleak.network

import android.annotation.SuppressLint
import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.wifi.WifiConfiguration
import android.net.wifi.WifiManager
import android.os.Build
import android.util.Log
import kotlinx.coroutines.channels.awaitClose
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.callbackFlow
import java.lang.reflect.Method
import java.net.Inet4Address
import java.net.NetworkInterface

/**
 * Manages the WiFi hotspot (AP mode) for the Lightleak exploit.
 *
 * The hotspot is used to:
 * 1. Get the target device to connect and store the stager payload in FCI
 * 2. Receive UDP packets from the device during exploitation
 */
class WifiApManager(private val context: Context) {

    companion object {
        private const val TAG = "WifiApManager"
        const val DEFAULT_SSID = "LightleakAP"
        const val GATEWAY_IP = "192.168.4.1"
        const val NETWORK_PREFIX = "192.168.4"
    }

    private val wifiManager: WifiManager =
        context.getSystemService(Context.WIFI_SERVICE) as WifiManager

    /**
     * Hotspot state
     */
    sealed class State {
        object Disabled : State()
        object Enabling : State()
        data class Enabled(val gatewayIp: String, val ssid: String) : State()
        data class Error(val message: String) : State()
    }

    /**
     * Checks if the hotspot is currently enabled.
     */
    @SuppressLint("MissingPermission")
    fun isHotspotEnabled(): Boolean {
        return try {
            val method: Method = wifiManager.javaClass.getDeclaredMethod("isWifiApEnabled")
            method.isAccessible = true
            method.invoke(wifiManager) as Boolean
        } catch (e: Exception) {
            false
        }
    }

    /**
     * Gets the local IP address of the hotspot interface.
     */
    fun getHotspotIpAddress(): String? {
        try {
            val interfaces = NetworkInterface.getNetworkInterfaces()
            while (interfaces.hasMoreElements()) {
                val networkInterface = interfaces.nextElement()
                if (networkInterface.name.startsWith("wlan") ||
                    networkInterface.name.startsWith("ap")
                ) {
                    val addresses = networkInterface.inetAddresses
                    while (addresses.hasMoreElements()) {
                        val address = addresses.nextElement()
                        if (address is Inet4Address && !address.isLoopbackAddress) {
                            return address.hostAddress
                        }
                    }
                }
            }
        } catch (e: Exception) {
            Log.e(TAG, "Failed to get hotspot IP", e)
        }
        return null
    }

    /**
     * Gets a list of connected clients.
     */
    @SuppressLint("MissingPermission", "HardwareIds")
    fun getConnectedClients(): List<String> {
        val clients = mutableListOf<String>()
        try {
            val arpTable = Runtime.getRuntime().exec("cat /proc/net/arp")
            val reader = arpTable.inputStream.bufferedReader()
            var line: String? = reader.readLine() // Skip header
            while (reader.readLine().also { line = it } != null) {
                line?.let {
                    val parts = it.split(Regex("\\s+"))
                    if (parts.size >= 4) {
                        val ip = parts[0]
                        val mac = parts[3]
                        if (mac != "00:00:00:00:00:00" && ip.startsWith(NETWORK_PREFIX)) {
                            clients.add("$ip ($mac)")
                        }
                    }
                }
            }
        } catch (e: Exception) {
            Log.e(TAG, "Failed to get connected clients", e)
        }
        return clients
    }

    /**
     * Waits for a device to connect to the hotspot.
     */
    suspend fun waitForDeviceConnection(timeoutMs: Long = 60000): String? {
        val startTime = System.currentTimeMillis()

        while (System.currentTimeMillis() - startTime < timeoutMs) {
            val clients = getConnectedClients()
            if (clients.isNotEmpty()) {
                return clients.first()
            }
            Thread.sleep(1000)
        }

        return null
    }

    /**
     * Starts the WiFi hotspot (legacy method using reflection).
     * Note: On Android 13+, this may require system apps or root.
     */
    @SuppressLint("MissingPermission")
    fun startHotspotLegacy(ssid: String, password: String): Boolean {
        return try {
            @Suppress("DEPRECATION")
            val config = WifiConfiguration().apply {
                this.SSID = "\"$ssid\""
                this.preSharedKey = "\"$password\""
                this.allowedKeyManagement.set(WifiConfiguration.KeyMgmt.WPA_PSK)
                this.allowedAuthAlgorithms.set(WifiConfiguration.AuthAlgorithm.OPEN)
            }

            val setConfigMethod: Method = wifiManager.javaClass.getDeclaredMethod(
                "setWifiApConfiguration",
                WifiConfiguration::class.java
            )
            setConfigMethod.isAccessible = true
            setConfigMethod.invoke(wifiManager, config)

            val setApMethod: Method = wifiManager.javaClass.getDeclaredMethod(
                "setWifiApEnabled",
                WifiConfiguration::class.java,
                Boolean::class.java
            )
            setApMethod.isAccessible = true
            val result = setApMethod.invoke(wifiManager, null, true) as Boolean

            Log.i(TAG, "Hotspot started: SSID=$ssid, result=$result")
            result
        } catch (e: Exception) {
            Log.e(TAG, "Failed to start hotspot", e)
            false
        }
    }

    /**
     * Stops the WiFi hotspot.
     */
    @SuppressLint("MissingPermission")
    fun stopHotspot() {
        try {
            val method: Method = wifiManager.javaClass.getDeclaredMethod(
                "setWifiApEnabled",
                WifiConfiguration::class.java,
                Boolean::class.java
            )
            method.isAccessible = true
            method.invoke(wifiManager, null, false)
            Log.i(TAG, "Hotspot stopped")
        } catch (e: Exception) {
            Log.e(TAG, "Failed to stop hotspot", e)
        }
    }
}
