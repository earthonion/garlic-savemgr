package com.garlicsaves.savemgr

import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.SocketTimeoutException

data class Console(val host: String, val label: String)

internal fun privateAddress(value: String): Boolean {
    val parts = value.split('.')
    if (parts.size != 4 || parts.any { !it.matches(Regex("0|[1-9][0-9]{0,2}")) || it.toInt() > 255 }) return false
    return parts[0] == "10" || parts[0] == "172" && parts[1].toInt() in 16..31 ||
        parts[0] == "192" && parts[1] == "168"
}

internal object Discovery {
    // Same read-only DDP search as GarlicTransfer. Only the selected console
    // receives a SaveMgr request. Never wake consoles or enumerate subnets.
    private const val REQUEST = "SRCH * HTTP/1.1\ndevice-discovery-protocol-version:00030000\n"

    fun parse(host: String, reply: String): Console? {
        if (!privateAddress(host) || !reply.startsWith("HTTP/1.1 200")) return null
        val fields = reply.lineSequence().filter { ':' in it }.associate {
            it.substringBefore(':').trim().lowercase() to it.substringAfter(':').trim()
        }
        if (!fields["host-type"].equals("PS5", ignoreCase = true)) return null
        val name = fields["host-name"].orEmpty().filterNot { it.isISOControl() }.take(64)
        return Console(host, name.ifBlank { "PlayStation 5" })
    }

    fun discover(): List<Console> {
        val results = linkedMapOf<String, Console>()
        DatagramSocket().use { socket ->
            socket.broadcast = true
            socket.soTimeout = 250
            val packet = REQUEST.toByteArray(Charsets.US_ASCII)
            socket.send(DatagramPacket(packet, packet.size, InetAddress.getByName("255.255.255.255"), 1006))
            val until = System.nanoTime() + 3_000_000_000L
            while (System.nanoTime() < until) {
                val response = DatagramPacket(ByteArray(4096), 4096)
                try {
                    socket.receive(response)
                } catch (_: SocketTimeoutException) {
                    continue
                }
                val host = response.address.hostAddress ?: continue
                parse(host, String(response.data, 0, response.length, Charsets.UTF_8))?.let { results[host] = it }
            }
        }
        return results.values.toList()
    }
}
