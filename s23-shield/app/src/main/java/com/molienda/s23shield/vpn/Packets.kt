package com.molienda.s23shield.vpn

/**
 * Minimal IPv4 / UDP / DNS packet handling for the on-device DNS firewall.
 * Only what's needed to read a DNS question and to write back a reply.
 */
object Packets {

    class DnsQuery(
        val srcIp: ByteArray,
        val dstIp: ByteArray,
        val srcPort: Int,
        val dstPort: Int,
        val dns: ByteArray,
        val name: String,
        val qtype: Int,
        val questionEnd: Int,
    )

    private fun u16(b: ByteArray, off: Int): Int =
        ((b[off].toInt() and 0xFF) shl 8) or (b[off + 1].toInt() and 0xFF)

    private fun put16(b: ByteArray, off: Int, v: Int) {
        b[off] = (v shr 8).toByte()
        b[off + 1] = v.toByte()
    }

    /** Returns the DNS query carried by an IPv4/UDP packet to port 53, or null. */
    fun parse(pkt: ByteArray, len: Int): DnsQuery? {
        if (len < 28) return null
        val version = (pkt[0].toInt() shr 4) and 0xF
        if (version != 4) return null
        val ihl = (pkt[0].toInt() and 0xF) * 4
        if (ihl < 20 || len < ihl + 8) return null
        if ((pkt[9].toInt() and 0xFF) != 17) return null          // UDP only
        val totalLen = u16(pkt, 2)
        if (totalLen > len || totalLen < ihl + 8) return null
        val fragBits = u16(pkt, 6)
        if ((fragBits and 0x2000) != 0 || (fragBits and 0x1FFF) != 0) return null // fragmented
        val srcPort = u16(pkt, ihl)
        val dstPort = u16(pkt, ihl + 2)
        if (dstPort != 53) return null
        val udpLen = u16(pkt, ihl + 4)
        val dnsStart = ihl + 8
        val dnsLen = minOf(udpLen - 8, totalLen - dnsStart)
        if (dnsLen < 12) return null
        val dns = pkt.copyOfRange(dnsStart, dnsStart + dnsLen)
        val q = parseQuestion(dns) ?: return null
        return DnsQuery(
            pkt.copyOfRange(12, 16), pkt.copyOfRange(16, 20),
            srcPort, dstPort, dns, q.first, q.second, q.third
        )
    }

    /** (name, qtype, offset just after the question) */
    fun parseQuestion(dns: ByteArray): Triple<String, Int, Int>? {
        if (dns.size < 12) return null
        if ((dns[2].toInt() and 0x80) != 0) return null           // it's a response
        if (u16(dns, 4) < 1) return null                          // no question
        val sb = StringBuilder()
        var pos = 12
        var labels = 0
        while (true) {
            if (pos >= dns.size) return null
            val l = dns[pos].toInt() and 0xFF
            if (l == 0) { pos++; break }
            if ((l and 0xC0) != 0) return null                    // no compression in questions
            if (pos + 1 + l > dns.size || ++labels > 127) return null
            if (sb.isNotEmpty()) sb.append('.')
            for (i in pos + 1..pos + l) {
                val ch = (dns[i].toInt() and 0xFF).toChar()
                sb.append(ch.lowercaseChar())
            }
            pos += 1 + l
        }
        if (pos + 4 > dns.size) return null
        val qtype = u16(dns, pos)
        return Triple(sb.toString(), qtype, pos + 4)
    }

    /** Builds a DNS "NXDOMAIN" answer (domain does not exist) for a blocked query. */
    fun blockedAnswer(q: DnsQuery): ByteArray {
        val r = q.dns.copyOfRange(0, q.questionEnd)
        // QR=1, keep opcode + RD; clear AA/TC
        r[2] = (0x80 or (q.dns[2].toInt() and 0x79)).toByte()
        r[3] = 0x83.toByte()                                     // RA=1, RCODE=3 (NXDOMAIN)
        put16(r, 4, 1)                                           // QDCOUNT
        put16(r, 6, 0); put16(r, 8, 0); put16(r, 10, 0)         // AN/NS/AR
        return r
    }

    /** Wraps a DNS payload into an IPv4/UDP packet answering [q]. */
    fun udpReply(q: DnsQuery, payload: ByteArray): ByteArray {
        val total = 20 + 8 + payload.size
        val p = ByteArray(total)
        p[0] = 0x45
        put16(p, 2, total)
        put16(p, 6, 0x4000)                                     // don't fragment
        p[8] = 64                                                // TTL
        p[9] = 17                                                // UDP
        System.arraycopy(q.dstIp, 0, p, 12, 4)
        System.arraycopy(q.srcIp, 0, p, 16, 4)
        put16(p, 10, checksum(p, 0, 20))
        put16(p, 20, q.dstPort)
        put16(p, 22, q.srcPort)
        put16(p, 24, 8 + payload.size)
        put16(p, 26, 0)                                          // UDP checksum optional on IPv4
        System.arraycopy(payload, 0, p, 28, payload.size)
        return p
    }

    private fun checksum(b: ByteArray, off: Int, len: Int): Int {
        var sum = 0L
        var i = off
        while (i < off + len - 1) {
            sum += u16(b, i)
            i += 2
        }
        if (len % 2 == 1) sum += (b[off + len - 1].toInt() and 0xFF) shl 8
        while (sum shr 16 != 0L) sum = (sum and 0xFFFF) + (sum shr 16)
        return sum.inv().toInt() and 0xFFFF
    }

    fun qtypeName(t: Int): String = when (t) {
        1 -> "A"; 28 -> "AAAA"; 5 -> "CNAME"; 15 -> "MX"; 16 -> "TXT"
        12 -> "PTR"; 33 -> "SRV"; 64 -> "SVCB"; 65 -> "HTTPS"; else -> "TYPE$t"
    }
}
