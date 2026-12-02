package io.myotis.engine.ios

import kotlinx.cinterop.ByteVar
import kotlinx.cinterop.CPointed
import kotlinx.cinterop.CPointer
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.StableRef
import kotlinx.cinterop.UnsafeNumber
import kotlinx.cinterop.alloc
import kotlinx.cinterop.asStableRef
import kotlinx.cinterop.get
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.ptr
import kotlinx.cinterop.readBytes
import kotlinx.cinterop.reinterpret
import kotlinx.cinterop.staticCFunction
import kotlinx.cinterop.value
import platform.darwin.DNSServiceQueryRecord
import platform.darwin.DNSServiceQueryRecordReply
import platform.darwin.DNSServiceProcessResult
import platform.darwin.DNSServiceRef
import platform.darwin.DNSServiceRefDeallocate
import platform.darwin.DNSServiceRefVar
import platform.darwin.kDNSServiceErr_NoError
import platform.darwin.kDNSServiceErr_NoSuchRecord
import platform.darwin.kDNSServiceFlagsAdd
import platform.darwin.kDNSServiceFlagsMoreComing
import platform.darwin.kDNSServiceFlagsReturnIntermediates
import platform.darwin.kDNSServiceFlagsTimeout

/**
 * The one in-flight lookup of a query, filled from the `DNSServiceQueryRecord`
 * callback and polled by the thread that opened the query.
 */
@OptIn(ExperimentalForeignApi::class)
internal class TxtAnswer {
    /** Every record's text, in answering order, its segments joined. */
    val records = ArrayList<String>()
    /** More replies are coming for this name. */
    var more = false
    /** The resolver answered "no such record" — an empty list, not a failure. */
    var noRecord = false
    /** A resolver error that ended the query; 0 while none. */
    var error = 0
}

/**
 * One EIP-1459 TXT lookup through the system resolver (#809). Blocks for the
 * answer: the C ABI calls it on an engine worker and `DNSServiceProcessResult`
 * waits for the next reply.
 *
 * Two flags carry the semantics. `ReturnIntermediates` makes mDNSResponder
 * deliver the negative answer too — without it a name with no TXT record leaves
 * the query open forever, and the engine would learn nothing. `Timeout` lets
 * the query itself expire (a resolver that never answers), instead of waiting
 * on a record that will not come; the engine also bounds the call, so a
 * `Timeout` arriving late costs only the thread it runs on.
 *
 * `DNSServiceQueryRecord` goes through the platform's own resolver stack, which
 * is what makes Private Relay, VPN DNS and per-app rules apply — asking the
 * network path's servers over plain UDP would not. Nothing is retried against a
 * public resolver, so a resolver that answers no TXT is a refusal the engine
 * reports once instead of walking.
 */
@OptIn(ExperimentalForeignApi::class, UnsafeNumber::class)
object IosTxtLookup : TxtLookupOwner {

    override fun txt(name: String): String? = memScoped {
        val answer = TxtAnswer()
        val answerRef = StableRef.create(answer)
        val ref = alloc<DNSServiceRefVar>()
        try {
            val opened = DNSServiceQueryRecord(
                sdRef = ref.ptr,
                flags = kDNSServiceFlagsReturnIntermediates or kDNSServiceFlagsTimeout,
                interfaceIndex = 0u,
                fullname = name,
                rrtype = 16u,   // TXT
                rrclass = 1u,   // IN
                callBack = REPLY,
                context = answerRef.asCPointer(),
            )
            if (opened != kDNSServiceErr_NoError || ref.value == null) {
                return@memScoped errorJson(opened)
            }
            val serviceRef = ref.value!!
            try {
                // Process results until nothing more is coming for the name, or the
                // resolver errors. `DNSServiceProcessResult` itself waits for the
                // next reply, so this never spins.
                while (true) {
                    val rc = DNSServiceProcessResult(serviceRef)
                    if (rc != kDNSServiceErr_NoError) {
                        answer.error = rc
                        break
                    }
                    if (!answer.more) break
                }
            } finally {
                DNSServiceRefDeallocate(serviceRef)
            }
            if (answer.records.isNotEmpty()) return@memScoped jsonArray(answer.records)
            // No TXT record at the name is an empty answer, like the port's (and
            // Android's); only a resolver error is a refusal the walk respects.
            if (answer.noRecord) return@memScoped "[]"
            errorJson(if (answer.error != 0) answer.error else kDNSServiceErr_NoSuchRecord)
        } finally {
            answerRef.dispose()
        }
    }
}

/** The `DNSServiceQueryRecord` reply, top level so `staticCFunction` takes it
 *  unbound: every record appended, an error remembered. */
@OptIn(ExperimentalForeignApi::class, UnsafeNumber::class)
@Suppress("UNUSED_PARAMETER")
private fun onReply(
    sdRef: DNSServiceRef?,
    flags: UInt,
    ifIndex: UInt,
    errorCode: Int,
    fullname: CPointer<ByteVar>?,
    rrtype: UShort,
    rrclass: UShort,
    rdlen: UShort,
    rdata: CPointer<out CPointed>?,
    ttl: UInt,
    context: CPointer<out CPointed>?,
) {
    val state = context?.asStableRef<TxtAnswer>()?.get() ?: return
    if (errorCode != kDNSServiceErr_NoError) {
        if (errorCode == kDNSServiceErr_NoSuchRecord) state.noRecord = true else state.error = errorCode
        state.more = false
        return
    }
    state.more = flags.toLong() and kDNSServiceFlagsMoreComing.toLong() != 0L
    if (rdata == null || rdlen.toInt() == 0) return
    if (flags.toLong() and kDNSServiceFlagsAdd.toLong() == 0L) return
    // The rdata is wire-format TXT: length-prefixed segments, joined in order as
    // EIP-1459 asks a long ENR to be read.
    state.records += txtText(rdata.reinterpret<ByteVar>().readBytes(rdlen.toInt()))
}

private val REPLY: DNSServiceQueryRecordReply = staticCFunction(::onReply)

/** Wire-format TXT rdata (length-prefixed segments) → its text. */
@OptIn(ExperimentalForeignApi::class)
private fun txtText(rdata: ByteArray): String {
    val sb = StringBuilder(rdata.size)
    var i = 0
    while (i < rdata.size) {
        val len = rdata[i++].toInt() and 0xff
        val end = minOf(rdata.size, i + len)
        sb.append(rdata.decodeToString(i, end))
        i = end
    }
    return sb.toString()
}

private fun errorJson(code: Int): String = """{"error":"DNSServiceQueryRecord: $code"}"""

private fun jsonArray(texts: List<String>): String =
    texts.joinToString(prefix = "[", postfix = "]") { "\"" + escape(it) + "\"" }

private fun escape(s: String): String {
    val sb = StringBuilder(s.length)
    for (c in s) {
        when (c) {
            '"' -> sb.append("\\\"")
            '\\' -> sb.append("\\\\")
            '\n' -> sb.append("\\n")
            '\r' -> sb.append("\\r")
            '\t' -> sb.append("\\t")
            else ->
                if (c < ' ') sb.append("\\u").append(c.code.toString(16).padStart(4, '0'))
                else sb.append(c)
        }
    }
    return sb.toString()
}

actual fun systemTxtLookup(): TxtLookupOwner = IosTxtLookup
