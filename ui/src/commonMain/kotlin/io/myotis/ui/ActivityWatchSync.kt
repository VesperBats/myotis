package io.myotis.ui

import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.putJsonArray

/**
 * Keeps the engine's address-activity watch list (`ChainHandle.setActivityWatch`,
 * docs/how-it-works/address-activity.md) equal to the Watch tab's addresses (#685).
 *
 * The list is what lets the Rust engine answer the Watch tab's reads from verified block
 * access lists instead of a snap proof that names the address: a watched account's balance
 * and nonce (and, with the engine's token-slot following, #973, the slots a `balanceOf` about
 * it proved). That costs one block access list and a header window per block while the list
 * is non-empty, so a host passes `follow = false` where it must not pay that (Android on a
 * metered network), and the list is emptied.
 *
 * The list is pushed only while the engine reports `"blockAccessLists": true` (ABI 65): the
 * chain's fork schedule has its blocks commit to a BAL (Sepolia; mainnet from its Amsterdam
 * fork, 2027-01-26). Before that a watch buys nothing and still costs a header window per
 * head, so the list is kept empty, and it is pushed by itself at the fork (owner's decision
 * on #974, 2026-12-28).
 *
 * The engine's list is additive, so a sync names what to drop as well: whatever the engine
 * reports watching, and whatever this object pushed before, that is not in the target.
 * One instance per host process; its memory of past pushes covers an engine that has not
 * anchored a head yet, which reports no list.
 */
class ActivityWatchSync {

    /** Per network: the addresses the last accepted push left watched. */
    private val pushed = HashMap<String, Set<String>>()

    /** Per network: the last `blockAccessLists` an engine reported, for a sync whose report
     *  is an error envelope (no anchored head yet, a paused chain). */
    private val bals = HashMap<String, Boolean>()

    /** One sync at a time: two at once could each read the other's list as stale. */
    private val lock = Mutex()

    /**
     * Make [network]'s engine list equal to [addresses] (lowercase `0x` hex), or empty
     * when [follow] is false or the engine reports that the chain's blocks commit to no BAL
     * yet (an error envelope: the last value reported, none yet = no). [report] is the engine's `addressActivityJson` (null: no
     * activity follower on this engine, and nothing is pushed); [push] is
     * `setActivityWatch`. Returns whether the engine's list is now the target: false when
     * the engine has no follower or refused the push (a paused chain: the next sync
     * pushes again).
     */
    suspend fun sync(
        network: String,
        addresses: Collection<String>,
        follow: Boolean,
        report: suspend () -> String?,
        push: suspend (String) -> Boolean,
    ): Boolean = lock.withLock {
        val reportJson = report() ?: return@withLock false
        val reportedBals = balsOf(reportJson)
        if (reportedBals != null) bals[network] = reportedBals
        val target = if (follow && (reportedBals ?: bals[network] ?: false)) addresses.mapTo(LinkedHashSet()) { it.lowercase() } else emptySet()
        val watching = watchingOf(reportJson)
        // Already the target: nothing to push (a host may sync on every tick).
        val json = if (watching == target) null else pushJson(target, pushed[network].orEmpty() + watching.orEmpty())
        if (json != null && !push(json)) return@withLock false
        pushed[network] = target
        true
    }

    companion object {
        /** `afterBlock` for a report read only for its `watching` list: an empty range. */
        const val REPORT_LIST_ONLY: Long = Long.MAX_VALUE

        private val json = Json { ignoreUnknownKeys = true }

        /**
         * The `setActivityWatch` JSON that turns a list holding [known] (or less) into
         * exactly [target]: `watch` the target, `unwatch` the rest of [known]. Null when
         * there is nothing to send: the target is empty and nothing is known watched.
         */
        fun pushJson(target: Set<String>, known: Set<String>): String? {
            val unwatch = known.map { it.lowercase() }.filterNot { it in target }.sorted()
            if (target.isEmpty() && unwatch.isEmpty()) return null
            return buildJsonObject {
                if (target.isNotEmpty()) putJsonArray("watch") { target.sorted().forEach { add(JsonPrimitive(it)) } }
                if (unwatch.isNotEmpty()) putJsonArray("unwatch") { unwatch.forEach { add(JsonPrimitive(it)) } }
            }.toString()
        }

        /** The `blockAccessLists` flag of an `addressActivityJson` report: whether the chain's
         *  blocks commit to a BAL at its head. False for a report without it (an engine before
         *  ABI 65); null for an error envelope or anything else unreadable. */
        fun balsOf(reportJson: String): Boolean? = runCatching {
            val obj = json.parseToJsonElement(reportJson) as? JsonObject ?: return null
            if (obj["watching"] !is JsonArray) return null
            (obj["blockAccessLists"] as? JsonPrimitive)?.booleanOrNull ?: false
        }.getOrNull()

        /** The `watching` list of an `addressActivityJson` report, lowercase; null for an
         *  error envelope (a paused chain, no anchored head) or anything else unreadable. */
        fun watchingOf(reportJson: String): Set<String>? = runCatching {
            val obj = json.parseToJsonElement(reportJson) as? JsonObject ?: return null
            val list = obj["watching"] as? JsonArray ?: return null
            list.mapNotNullTo(LinkedHashSet()) { it.jsonPrimitive.contentOrNull?.lowercase() }
        }.getOrNull()
    }
}
