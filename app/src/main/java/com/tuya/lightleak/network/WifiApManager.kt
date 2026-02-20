package com.tuya.lightleak.network

import android.annotation.SuppressLint
import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.wifi.SoftApConfiguration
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
 *
 * For BK7231T: FCI is stored at flash offset 0x1E2000
 * For BK7231N: FCI is stored at flash offset 0x1D1000
 */
class WifiApManager(private val context: Context) {

    companion object {
        private const val TAG = "WifiApManager"

        // Default hotspot configuration
        const val DEFAULT_SSID = "LightleakAP"
        const val DEFAULT_PASSWORD = "lightleak123" // Will be replaced with stager payload

        // Gateway IP for the hotspot network
        const val GATEWAY_IP = "192.168.4.1"
        const val NETWORK_PREFIX = "192.168.4"
    }

    private val wifiManager: WifiManager =
        context.getSystemService(Context.WIFI_SERVICE) as WifiManager
    private val connectivityManager: ConnectivityManager =
        context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager

    private var hotspotNetwork: Network? = null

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
     * Starts the WiFi hotspot with the stager payload in the password field.
     *
     * @param password The WiFi password containing the stager payload (max 63 chars)
     * @param ssid The network SSID
     * @return Flow emitting hotspot state changes
     */
    @SuppressLint("MissingPermission", "NewApi")
    fun startHotspot(
        password: String = DEFAULT_PASSWORD,
        ssid: String = DEFAULT_SSID
    ): Flow<State> = callbackFlow {
        trySend(State.Enabling)

        // Validate password length (WPA2-PSK requires 8-63 characters)
        if (password.length < 8 || password.length > 63) {
            trySend(State.Error("Password must be 8-63 characters"))
            close()
            return@callbackFlow
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            // Android 11+ uses SoftApConfiguration
            val config = SoftApConfiguration.Builder()
                .setSsid(ssid)
                .setPassphrase(password, SoftApConfiguration.SECURITY_TYPE_WPA2_PSK)
                .setBand(SoftApConfiguration.BAND_2GHZ)
                .build()

            val callback = object : WifiManager.LocalOnlyHotspotCallback() {
                override fun onRegistered(reservation: WifiManager.LocalOnlyHotspotReservation) {
                    hotspotNetwork = reservation.wifiAdapter.network
                    trySend(State.Enabled(GATEWAY_IP, ssid))
                    Log.i(TAG, "Hotspot started: SSID=$ssid")
                }

                override fun onFailed(reason: Int) {
                    trySend(State.Error("Failed to start hotspot: reason=$reason"))
                    Log.e(TAG, "Hotspot failed: reason=$reason")
                }
            }

            wifiManager.startLocalOnlyHotspot(callback, null)

        } else {
            // Legacy method using reflection for older Android versions
            @Suppress("DEPRECATION")
            val config = WifiConfiguration().apply {
                this.SSID = "\"$ssid\""
                this.preSharedKey = "\"$password\""
                this.allowedKeyManagement.set(WifiConfiguration.KeyMgmt.WPA_PSK)
                this.allowedAuthAlgorithms.set(WifiConfiguration.AuthAlgorithm.OPEN)
            }

            try {
                val method: Method = wifiManager.javaClass.getDeclaredMethod(
                    "setWifiApConfiguration",
                    WifiConfiguration::class.java
                )
                method.isAccessible = true
                method.invoke(wifiManager, config)

                val setApMethod: Method = wifiManager.javaClass.getDeclaredMethod(
                    "setWifiApEnabled",
                    WifiConfiguration::class.java,
                    Boolean::class.java
                )
                setApMethod.isAccessible = true
                val result = setApMethod.invoke(wifiManager, null, true) as Boolean

                if (result) {
                    // Wait for hotspot to be enabled
                    Thread.sleep(2000)
                    hotspotNetwork = getHotspotNetwork()
                    trySend(State.Enabled(GATEWAY_IP, ssid))
                } else {
                    trySend(State.Error("Failed to enable hotspot"))
                }
            } catch (e: Exception) {
                trySend(State.Error("Failed to configure hotspot: ${e.message}"))
                Log.e(TAG, "Hotspot configuration failed", e)
            }
        }

        awaitClose {
            stopHotspot()
        }
    }

    /**
     * Stops the WiFi hotspot.
     */
    @SuppressLint("MissingPermission", "NewApi")
    fun stopHotspot() {
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                wifiManager.stopLocalOnlyHotspot()
            } else {
                val method: Method = wifiManager.javaClass.getDeclaredMethod(
                    "setWifiApEnabled",
                    WifiConfiguration::class.java,
                    Boolean::class.java
                )
                method.isAccessible = true
                method.invoke(wifiManager, null, false)
            }
            hotspotNetwork = null
            Log.i(TAG, "Hotspot stopped")
        } catch (e: Exception) {
            Log.e(TAG, "Failed to stop hotspot", e)
        }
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
     * Gets the hotspot network interface.
     */
    private fun getHotspotNetwork(): Network? {
        val networks = connectivityManager.allNetworks
        for (network in networks) {
            val caps = connectivityManager.getNetworkCapabilities(network)
            if (caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true) {
                return network
            }
        }
        return null
    }

    /**
     * Gets the local IP address of the hotspot interface.
     */
    fun getHotspotIpAddress(): String? {
        try {
            val interfaces = NetworkInterface.getNetworkInterfaces()
            while (interfaces.hasMoreElements()) {
                val networkInterface = interfaces.nextElement()

                // Look for wlan interface (usually the hotspot)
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
     * Note: This requires reflection and may not work on all devices.
     */
    @SuppressLint("MissingPermission", "HardwareIds")
    fun getConnectedClients(): List<String> {
        val clients = mutableListOf<String>()
        try {
            // Try to read /proc/net/arp for connected clients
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
     *
     * @param timeoutMs Timeout in milliseconds
     * @return MAC address of connected device, or null if timeout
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
}
