package com.tuya.lightleak.network

import android.util.Log
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.isActive
import kotlinx.coroutines.withContext
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.SocketTimeoutException
import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * Handles UDP communication with Tuya devices.
 *
 * Tuya devices in AP mode listen on UDP port 6669.
 * The exploit sends specially crafted packets to this port.
 *
 * Communication flow:
 * 1. Device enters AP mode and listens on UDP 6669
 * 2. App sends exploit packet with long token to trigger OOB write
 * 3. Device executes stager code from FCI password field
 * 4. App sends command packets to stager
 * 5. Stager executes commands and device can send responses
 */
class UdpCommunication {

    companion object {
        private const val TAG = "UdpCommunication"

        const val TUYA_UDP_PORT = 6669
        const val RESPONSE_PORT = 6670
        const val SOCKET_TIMEOUT_MS = 5000
        const val MAX_PACKET_SIZE = 2048
    }

    private var socket: DatagramSocket? = null
    private var responseSocket: DatagramSocket? = null

    /**
     * Initializes the UDP socket.
     */
    suspend fun init(): Boolean = withContext(Dispatchers.IO) {
        try {
            socket = DatagramSocket(null).apply {
                reuseAddress = true
                bind(InetSocketAddress(0)) // Bind to any available port
                soTimeout = SOCKET_TIMEOUT_MS
            }

            responseSocket = DatagramSocket(null).apply {
                reuseAddress = true
                bind(InetSocketAddress(RESPONSE_PORT))
                soTimeout = SOCKET_TIMEOUT_MS
            }

            Log.i(TAG, "UDP sockets initialized")
            true
        } catch (e: Exception) {
            Log.e(TAG, "Failed to initialize UDP sockets", e)
            false
        }
    }

    /**
     * Sends a UDP packet to the specified address.
     *
     * @param data Packet data
     * @param address Destination IP address
     * @param port Destination port (default: Tuya AP mode port)
     */
    suspend fun sendPacket(
        data: ByteArray,
        address: String,
        port: Int = TUYA_UDP_PORT
    ): Boolean = withContext(Dispatchers.IO) {
        try {
            val destAddress = InetAddress.getByName(address)
            val packet = DatagramPacket(data, data.size, destAddress, port)
            socket?.send(packet)
            Log.d(TAG, "Sent ${data.size} bytes to $address:$port")
            true
        } catch (e: Exception) {
            Log.e(TAG, "Failed to send packet", e)
            false
        }
    }

    /**
     * Sends a UDP packet and waits for a response.
     *
     * @param data Packet data
     * @param address Destination IP address
     * @param port Destination port
     * @param timeoutMs Response timeout
     * @return Response data, or null if no response
     */
    suspend fun sendAndReceive(
        data: ByteArray,
        address: String,
        port: Int = TUYA_UDP_PORT,
        timeoutMs: Int = SOCKET_TIMEOUT_MS
    ): ByteArray? = withContext(Dispatchers.IO) {
        try {
            val destAddress = InetAddress.getByName(address)

            // Send packet
            val sendPacket = DatagramPacket(data, data.size, destAddress, port)
            socket?.send(sendPacket)
            Log.d(TAG, "Sent ${data.size} bytes to $address:$port")

            // Receive response
            val buffer = ByteArray(MAX_PACKET_SIZE)
            val receivePacket = DatagramPacket(buffer, buffer.size)
            val originalTimeout = socket?.soTimeout
            socket?.soTimeout = timeoutMs

            try {
                socket?.receive(receivePacket)
                val responseData = buffer.copyOf(receivePacket.length)
                Log.d(TAG, "Received ${responseData.size} bytes from ${receivePacket.address}")
                responseData
            } catch (e: SocketTimeoutException) {
                Log.d(TAG, "No response received (timeout)")
                null
            } finally {
                if (originalTimeout != null) {
                    socket?.soTimeout = originalTimeout
                }
            }
        } catch (e: Exception) {
            Log.e(TAG, "Failed to send/receive packet", e)
            null
        }
    }

    /**
     * Receives a UDP packet from any sender.
     *
     * @param timeoutMs Receive timeout
     * @return Received packet data and source address, or null if timeout
     */
    suspend fun receivePacket(
        timeoutMs: Int = SOCKET_TIMEOUT_MS
    ): ReceivedPacket? = withContext(Dispatchers.IO) {
        try {
            val buffer = ByteArray(MAX_PACKET_SIZE)
            val packet = DatagramPacket(buffer, buffer.size)
            val originalTimeout = socket?.soTimeout
            socket?.soTimeout = timeoutMs

            try {
                socket?.receive(packet)
                val data = buffer.copyOf(packet.length)
                Log.d(TAG, "Received ${data.size} bytes from ${packet.address.hostAddress}")
                ReceivedPacket(
                    data = data,
                    sourceAddress = packet.address.hostAddress ?: "",
                    sourcePort = packet.port
                )
            } catch (e: SocketTimeoutException) {
                null
            } finally {
                if (originalTimeout != null) {
                    socket?.soTimeout = originalTimeout
                }
            }
        } catch (e: Exception) {
            Log.e(TAG, "Failed to receive packet", e)
            null
        }
    }

    /**
     * Receives response packets on the response port.
     * The proper payload sends firmware data to this port.
     */
    suspend fun receiveResponse(
        timeoutMs: Int = SOCKET_TIMEOUT_MS
    ): ReceivedPacket? = withContext(Dispatchers.IO) {
        try {
            val buffer = ByteArray(MAX_PACKET_SIZE)
            val packet = DatagramPacket(buffer, buffer.size)
            val originalTimeout = responseSocket?.soTimeout
            responseSocket?.soTimeout = timeoutMs

            try {
                responseSocket?.receive(packet)
                val data = buffer.copyOf(packet.length)
                Log.d(TAG, "Received response: ${data.size} bytes from ${packet.address.hostAddress}")
                ReceivedPacket(
                    data = data,
                    sourceAddress = packet.address.hostAddress ?: "",
                    sourcePort = packet.port
                )
            } catch (e: SocketTimeoutException) {
                null
            } finally {
                if (originalTimeout != null) {
                    responseSocket?.soTimeout = originalTimeout
                }
            }
        } catch (e: Exception) {
            Log.e(TAG, "Failed to receive response", e)
            null
        }
    }

    /**
     * Closes the UDP sockets.
     */
    fun close() {
        socket?.close()
        socket = null
        responseSocket?.close()
        responseSocket = null
        Log.i(TAG, "UDP sockets closed")
    }

    /**
     * Represents a received UDP packet.
     */
    data class ReceivedPacket(
        val data: ByteArray,
        val sourceAddress: String,
        val sourcePort: Int
    ) {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (javaClass != other?.javaClass) return false
            other as ReceivedPacket
            if (!data.contentEquals(other.data)) return false
            if (sourceAddress != other.sourceAddress) return false
            if (sourcePort != other.sourcePort) return false
            return true
        }

        override fun hashCode(): Int {
            var result = data.contentHashCode()
            result = 31 * result + sourceAddress.hashCode()
            result = 31 * result + sourcePort
            return result
        }
    }
}
