package io.myotis.engine.ios

/**
 * What the engine calls for one EIP-1459 TXT lookup (#809), through the C ABI's
 * `myotis_txt_lookup_fn`. On a device this is [IosTxtLookup] over
 * `DNSServiceQueryRecord`; the tests pass their own.
 *
 * The answer is UTF-8 JSON: an array of the TXT records' texts at [name], each
 * string one record with its segments joined, or an object `{"error": "..."}`
 * when the resolver refused or the lookup failed. null reads as "no answer" —
 * the walk then treats the resolver as having refused, and asks no other one.
 */
fun interface TxtLookupOwner {
    fun txt(name: String): String?
}

/**
 * The device's lookup. `DNSService` is the only API that honours the user's
 * resolver configuration (a VPN's or a profile's DNS, Private Relay) — reading
 * the server list out of the network path and calling UDP ourselves would
 * bypass it.
 */
expect fun systemTxtLookup(): TxtLookupOwner
