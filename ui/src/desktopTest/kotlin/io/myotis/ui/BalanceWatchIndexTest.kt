package io.myotis.ui

import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.long
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The balance watch's search of a change's gap through the addr1 address index
 * ([WatchReader.history]): the index names the blocks, the scan's own per-block check verifies
 * each one.
 */
class BalanceWatchIndexTest {

    // ---- the case that asked for it: Ethereum mainnet, 2026-12-06 ----
    //
    // myotis.eth's USDC went 7.299695 → 0.431468 between two checks 131,408 blocks apart. A
    // relayer pulled 6.868227 USDC with a permit the address had signed (tx 0xc1b1833d…, block
    // 26,573,524): the address sent no transaction, and appears only in the logs' topics
    // (Approval, Transfer). The 64-block scan saw nothing; the live addr1 index on Swarm (from
    // block 26,570,368) lists block 26,573,524 tx 9 with the role "topic".

    private val holder = "0x51fd612218249b9f4cf76cbc80258bcc75d79f0d"
    private val usdc = Token("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", "USDC", 6)
    private val puller = "0x425e7c0c12e60bc7fe106ac3b44fa9d0602ca0ab"
    private val feeTaker = "0x000000000050a4bbbc2e57804395a0c209353e1c"
    private val pullTx = "0xc1b1833df13199eb635b7db93fb5bc6c31d5a795d05c9c96b5d65187c0f253c2"
    private val lastCheck = 26_463_210L
    private val now = 26_594_618L
    private val pullBlock = 26_573_524L
    private val indexStart = 26_570_368L

    private fun usdcChangeReader(history: String?) = IndexReader(history).apply {
        balances[holder] = account(holder, "134952000000000000", block = now)
        tokenBalances[usdc.key] = hashMapOf(holder to "431468")
        callBlock = now
        // The scan's 64 blocks: nothing of the address's.
        for (b in now - 63..now) receipts[b] = receiptsJson()
        receipts[pullBlock] = receiptsJson(
            approvalLog(usdc.address, holder, puller, "0x68cd03", pullTx),
            transferLog(usdc.address, holder, puller, "0x68cd03", pullTx),
            transferLog(usdc.address, puller, feeTaker, "0x116de", pullTx),
        )
        // The other block the index names (a log word and topic, not a USDC move).
        receipts[26_573_530] = receiptsJson(
            transferLog("0x" + "cd".repeat(20), "0x" + "11".repeat(20), holder, "0x1", "0x" + "ee".repeat(32)),
        )
    }

    /** The engine's page for the asked range: the index covers it from [indexStart] on. */
    private fun usdcPage(from: Long, to: Long) = """{"importer":"0xf234bf24d08b794704a2ef11d60ffe967a904d16",
        "headUpdate":385,"coveredFrom":$indexStart,"coveredTo":26595071,"headGap":null,
        "tailGap":{"fromBlock":$from,"toBlock":${indexStart - 1}},"gaps":[],"fromBlock":$from,"toBlock":$to,
        "roles":["topic"],"entries":[
          {"block":26573530,"slot":399,"roles":["topic","word"],"state":"unverified"},
          {"block":$pullBlock,"slot":10,"roles":["topic"],"state":"unverified"}],"next":null}"""

    private val usdcState = WatchState(
        addresses = mapOf(
            holder to WatchAddressState(WatchSeen("134952000000000000", 3, lastCheck, -1, 0)),
            BalanceWatch.key(holder, BalanceWatch.tokenAsset(usdc)) to
                WatchAddressState(WatchSeen("7299695", 0, lastCheck, -1, 0)),
        ),
    )

    @Test
    fun thePermitPullIsFoundThroughTheIndexAndVerifiedInItsReceipts() = runBlocking {
        val r = usdcChangeReader(history = null).apply { pageFor = { f, t -> usdcPage(f, t) } }
        val c = BalanceWatch.check(
            listOf(WatchEntry(holder, "myotis.eth")), usdcState, r, nowMs = 9, tokens = listOf(usdc),
        ).changes.single()

        assertEquals(BalanceWatch.tokenAsset(usdc), c.asset)
        assertEquals(WatchSearch.PARTIAL, c.search)
        // The cause: the Transfer out of the address, read from the block's verified receipts.
        assertEquals(
            listOf(WatchCause(WatchCauseKind.SENT, pullBlock, pullTx, puller, "6868227")),
            c.causes,
        )
        // The index was asked for the blocks the scan did not reach, by the token roles.
        val asked = Json.parseToJsonElement(r.historyAsks.single().second) as JsonObject
        assertEquals(lastCheck + 1, (asked["fromBlock"] as JsonPrimitive).long)
        assertEquals(now - 64, (asked["toBlock"] as JsonPrimitive).long)
        assertEquals(listOf("topic"), (asked["roles"] as JsonArray).map { (it as JsonPrimitive).content })
        val i = c.index!!
        assertEquals(WatchIndexOutcome.SEARCHED, i.outcome)
        assertEquals(listOf(WatchBlockRange(lastCheck + 1, indexStart - 1)), i.uncovered)
        assertEquals(2, i.candidates)
        assertEquals(2, i.checked)
        assertFalse(i.more)
        // Only the named blocks were read beyond the scan.
        assertTrue(r.receiptReads.containsAll(listOf(pullBlock, 26_573_530L)))
        assertEquals(64 + 2, r.receiptReads.size)

        val text = BalanceWatch.notificationText(c, "ETH")
        assertTrue(text, text.contains("Sent 6.868227 USDC to 0x425e…a0ab (tx 0xc1b1…53c2)"))
        assertTrue(
            text,
            text.contains(
                "Address index (Swarm): searched blocks 26,463,211–26,594,554 except " +
                    "26,463,211–26,570,367 (not searched: outside the index, or not delivered by Swarm); it names 2 blocks.",
            ),
        )
        assertTrue(text, text.contains("rests on the index's publisher"))
    }

    @Test
    fun anIndexSearchSurvivesTheStore() = runBlocking {
        val r = usdcChangeReader(history = null).apply { pageFor = { f, t -> usdcPage(f, t) } }
        val out = BalanceWatch.check(listOf(WatchEntry(holder, "")), usdcState, r, nowMs = 9, tokens = listOf(usdc))
        val stored = BalanceWatch.parseState(BalanceWatch.serializeState(out.state))
        assertEquals(out.changes.single(), stored.changes.single())
    }

    @Test
    fun aRefusalMeansNoSearchAndTheOldWording() = runBlocking {
        // No importer key for the chain, Tor on, no Swarm reader: the engine's permanent -32602.
        val r = usdcChangeReader("""{"error":"no importer key for chain 1","code":-32602}""")
        val c = BalanceWatch.check(listOf(WatchEntry(holder, "")), usdcState, r, nowMs = 9, tokens = listOf(usdc))
            .changes.single()
        assertNull(c.index)
        assertEquals(emptyList<WatchCause>(), c.causes)
        assertEquals(
            "No Transfer of USDC to or from this address in the newest blocks 26,594,555–26,594,618; " +
                "the change happened in the 131,408 blocks since the last check.",
            BalanceWatch.causeSummary(c, "ETH"),
        )
    }

    @Test
    fun aHostWithoutAnIndexSearchesNothing() = runBlocking {
        val r = usdcChangeReader(history = null)
        val c = BalanceWatch.check(listOf(WatchEntry(holder, "")), usdcState, r, nowMs = 9, tokens = listOf(usdc))
            .changes.single()
        assertNull(c.index)
        assertEquals(1, r.historyAsks.size) // asked once, answered "no index" (null)
    }

    @Test
    fun anIndexThatDidNotAnswerSaysSo() = runBlocking {
        val r = usdcChangeReader("""{"error":"Swarm read failed: retrieval timed out"}""")
        val c = BalanceWatch.check(listOf(WatchEntry(holder, "")), usdcState, r, nowMs = 9, tokens = listOf(usdc))
            .changes.single()
        assertEquals(WatchIndexOutcome.UNAVAILABLE, c.index?.outcome)
        assertTrue(
            BalanceWatch.causeSummary(c, "ETH"),
            BalanceWatch.causeSummary(c, "ETH").endsWith(
                "The address index could not be read, so blocks 26,463,211–26,594,554 were not searched.",
            ),
        )
    }

    @Test
    fun aGapTheScanCoveredAsksNoIndex() = runBlocking {
        val state = WatchState(
            addresses = mapOf(
                holder to WatchAddressState(WatchSeen("134952000000000000", 3, now - 10, -1, 0)),
                BalanceWatch.key(holder, BalanceWatch.tokenAsset(usdc)) to
                    WatchAddressState(WatchSeen("7299695", 0, now - 10, -1, 0)),
            ),
        )
        val r = usdcChangeReader(history = null).apply { pageFor = { f, t -> usdcPage(f, t) } }
        val c = BalanceWatch.check(listOf(WatchEntry(holder, "")), state, r, nowMs = 9, tokens = listOf(usdc))
            .changes.single()
        assertEquals(WatchSearch.COMPLETE, c.search)
        assertNull(c.index)
        assertTrue(r.historyAsks.isEmpty())
    }

    @Test
    fun noScanWindowMeansNoIndexSearchEither() = runBlocking {
        val r = usdcChangeReader(history = null).apply { pageFor = { f, t -> usdcPage(f, t) } }
        val c = BalanceWatch.check(
            listOf(WatchEntry(holder, "")), usdcState, r, nowMs = 9, maxScanBlocks = 0, tokens = listOf(usdc),
        ).changes.single()
        assertNull(c.index)
        assertTrue(r.historyAsks.isEmpty())
    }

    // ---- the native search ----

    private val alice = "0x" + "a1".repeat(20)
    private val bob = "0x" + "b2".repeat(20)

    @Test
    fun aNativeChangeIsCheckedInTheNamedBlocksAndNoInternalCallIsAskedFor() = runBlocking {
        val r = IndexReader(null).apply {
            balances[alice] = account(alice, "7", block = 1_000, nonce = 1)
            for (b in 937L..1_000L) blocks[b] = blockJson(b)
            // Block 500: alice sent 2 wei to bob.
            blocks[500] = blockJson(500, tx("0x" + "50".repeat(32), alice, bob, "0x2"))
            pageFor = { from, to ->
                """{"coveredFrom":0,"coveredTo":2000,"headGap":null,"tailGap":null,"gaps":[],
                   "fromBlock":$from,"toBlock":$to,"entries":[
                     {"block":700,"slot":2,"roles":["trace"]},
                     {"block":500,"slot":1,"roles":["from","trace"]}],"next":null}"""
            }
        }
        val state = WatchState(addresses = mapOf(alice to WatchAddressState(WatchSeen("9", 0, 100, -1, 0))))
        val c = BalanceWatch.check(listOf(WatchEntry(alice, "")), state, r, nowMs = 9).changes.single()
        val asked = Json.parseToJsonElement(r.historyAsks.single().second) as JsonObject
        // Internal calls (`trace`) are not asked for: no verified block data could confirm one,
        // and only verified causes are shown.
        assertEquals(
            listOf("from", "to", "block"),
            (asked["roles"] as JsonArray).map { (it as JsonPrimitive).content },
        )
        assertEquals(listOf(WatchCause(WatchCauseKind.SENT, 500, "0x" + "50".repeat(32), bob, "2")), c.causes)
        val i = c.index!!
        // A trace-only entry an engine answered anyway is neither read nor counted.
        assertEquals(1, i.candidates)
        assertEquals(1, i.checked)
        assertFalse(700L in r.blockReads)
        val text = BalanceWatch.causeSummary(c, "ETH")
        assertTrue(text, text.contains("Address index (Swarm): searched blocks 101–936; it names 1 block."))
        // The text says what was not searched, and shows nothing unverified.
        assertTrue(text, text.contains("Internal calls were not searched."))
        assertFalse(text, text.contains("unverified"))
    }

    @Test
    fun mainnetDefaultsToTheLiveIndexAndNoOtherNetworkHasADefault() {
        val key = BalanceWatch.defaultAddressIndexImporter("mainnet")
        assertEquals("0xf234bf24d08b794704a2ef11d60ffe967a904d16", key)
        // Stored as the setting stores a key: lowercase, and one the Watch tab's save accepts.
        assertEquals(key, BalanceWatch.normalizeAddress(key))
        assertTrue(Eip55.isValid(key))
        for (net in listOf("sepolia", "gnosis", "chiado")) assertEquals("", BalanceWatch.defaultAddressIndexImporter(net))
    }

    @Test
    fun atMostSixteenNamedBlocksAreReadNewestFirst() = runBlocking {
        val named = (1L..20L).map { 200L + it * 10 } // 210..400
        val r = IndexReader(null).apply {
            balances[alice] = account(alice, "7", block = 1_000)
            for (b in 937L..1_000L) blocks[b] = blockJson(b)
            for (b in named) blocks[b] = blockJson(b)
            pageFor = { from, to ->
                """{"headGap":null,"tailGap":null,"gaps":[],"fromBlock":$from,"toBlock":$to,"entries":[""" +
                    named.reversed().joinToString(",") { """{"block":$it,"slot":1,"roles":["to"]}""" } +
                    """],"next":null}"""
            }
        }
        val state = WatchState(addresses = mapOf(alice to WatchAddressState(WatchSeen("9", 0, 100, -1, 0))))
        val c = BalanceWatch.check(listOf(WatchEntry(alice, "")), state, r, nowMs = 9).changes.single()
        val i = c.index!!
        assertEquals(20, i.candidates)
        assertEquals(BalanceWatch.MAX_INDEX_BLOCKS, i.checked)
        assertTrue(i.more)
        assertEquals(named.reversed().take(BalanceWatch.MAX_INDEX_BLOCKS), r.blockReads.drop(64))
        assertTrue(
            BalanceWatch.causeSummary(c, "ETH"),
            BalanceWatch.causeSummary(c, "ETH").contains("it names at least 20 blocks, the newest 16 read."),
        )
    }

    @Test
    fun aPageRangeOutsideTheAskIsClipped() {
        val p = BalanceWatch.parseIndexPage(
            """{"headGap":{"fromBlock":950,"toBlock":null},"tailGap":{"fromBlock":0,"toBlock":120},
               "gaps":[{"fromBlock":300,"toBlock":310}],"entries":[{"block":50,"slot":1,"roles":["to"]},
               {"block":400,"slot":1,"roles":["to"]}],"next":"3:400:1"}""",
            from = 101, to = 936,
        ) as BalanceWatch.IndexPage.Entries
        assertEquals(listOf(WatchBlockRange(300, 310), WatchBlockRange(101, 120)), p.uncovered)
        assertEquals(listOf(400L), p.entries.map { it.block })
        assertTrue(p.more)
    }

    @Test
    fun overlappingUncoveredRangesAreMerged() {
        assertEquals(
            listOf(WatchBlockRange(120, 199), WatchBlockRange(100, 105)),
            BalanceWatch.mergeRanges(
                listOf(WatchBlockRange(150, 199), WatchBlockRange(120, 160), WatchBlockRange(100, 105), WatchBlockRange(161, 170)),
            ),
        )
    }

    @Test
    fun twoChangedTokensOfOneAddressShareOneIndexRead() = runBlocking {
        val dai = Token("0x6B175474E89094C44Da98b954EedeAC495271d0F", "DAI", 18)
        val r = usdcChangeReader(history = null).apply {
            pageFor = { f, t -> usdcPage(f, t) }
            tokenBalances[dai.key] = hashMapOf(holder to "830639613202492681")
        }
        val state = usdcState.copy(
            addresses = usdcState.addresses +
                (BalanceWatch.key(holder, BalanceWatch.tokenAsset(dai)) to WatchAddressState(WatchSeen("0", 0, lastCheck, -1, 0))),
        )
        val changes = BalanceWatch.check(listOf(WatchEntry(holder, "")), state, r, nowMs = 9, tokens = listOf(usdc, dai)).changes
        assertEquals(2, changes.size)
        assertTrue(changes.all { it.index?.outcome == WatchIndexOutcome.SEARCHED })
        assertEquals(1, r.historyAsks.size)
    }

    // ---- fixtures ----

    private class IndexReader(private val historyAnswer: String?) : WatchReader {
        val balances = HashMap<String, AccountResult>()
        val blocks = HashMap<Long, String>()
        val blockReads = ArrayList<Long>()
        val tokenBalances = HashMap<String, HashMap<String, String>>()
        val receipts = HashMap<Long, String>()
        val receiptReads = ArrayList<Long>()
        var callBlock = -1L
        /** The page the index answers for a range; null: [historyAnswer]. */
        var pageFor: ((Long, Long) -> String)? = null
        val historyAsks = ArrayList<Pair<String, String>>()

        override suspend fun account(address: String): AccountResult =
            balances[address] ?: throw IllegalStateException("Node is not running")

        override suspend fun block(number: Long): String? {
            blockReads += number
            return blocks[number]
        }

        override suspend fun call(to: String, data: String): EthCallResult {
            val raw = tokenBalances[to.lowercase()]?.get("0x" + data.takeLast(40))
                ?: return EthCallResult(EthCallStatus.OK, "0x", blockNumber = callBlock)
            return EthCallResult(
                EthCallStatus.OK, "0x" + java.math.BigInteger(raw).toString(16).padStart(64, '0'), blockNumber = callBlock,
            )
        }

        override suspend fun receipts(number: Long): String? {
            receiptReads += number
            return receipts[number]
        }

        override suspend fun history(address: String, optionsJson: String): String? {
            historyAsks += address to optionsJson
            val o = Json.parseToJsonElement(optionsJson) as JsonObject
            return pageFor?.invoke((o["fromBlock"] as JsonPrimitive).long, (o["toBlock"] as JsonPrimitive).long)
                ?: historyAnswer
        }
    }

    private fun topic(a: String) = "0x" + "0".repeat(24) + a.drop(2).lowercase()

    private fun transferLog(token: String, from: String, to: String, amountHex: String, tx: String) =
        """{"address":"$token","topics":["${BalanceWatch.TRANSFER_TOPIC}","${topic(from)}","${topic(to)}"],""" +
            """"data":"$amountHex","transactionHash":"$tx"}"""

    private fun approvalLog(token: String, owner: String, spender: String, amountHex: String, tx: String) =
        """{"address":"$token","topics":["0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925",""" +
            """"${topic(owner)}","${topic(spender)}"],"data":"$amountHex","transactionHash":"$tx"}"""

    private fun receiptsJson(vararg logs: String) =
        """[{"transactionHash":"0xaa","status":"0x1","logs":[${logs.joinToString(",")}]}]"""

    private fun tx(hash: String, from: String, to: String?, valueHex: String) =
        """{"hash":"$hash","from":"$from","to":${to?.let { "\"$it\"" } ?: "null"},"value":"$valueHex","input":"0x"}"""

    private fun blockJson(n: Long, vararg txs: String) =
        """{"number":"0x${n.toString(16)}","miner":"0x${"00".repeat(20)}","transactions":[${txs.joinToString(",")}]}"""
}
