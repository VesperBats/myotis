package io.myotis.ui

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ActivityWatchSyncTest {

    private val a = "0x" + "aa".repeat(20)
    private val b = "0x" + "bb".repeat(20)
    private val c = "0x" + "cc".repeat(20)

    private fun report(vararg watching: String, bals: Boolean = true) =
        """{"from":2,"to":1,"base":{"block":1,"hash":null},"gaps":{"account":[],"log":[]},"touched":[],""" +
            """"watching":[${watching.joinToString(",") { "\"$it\"" }}],"blockAccessLists":$bals}"""

    @Test
    fun the_push_watches_the_target_and_drops_the_rest() {
        assertEquals("""{"watch":["$a","$b"],"unwatch":["$c"]}""", ActivityWatchSync.pushJson(setOf(b, a), setOf(a, c)))
        assertEquals("""{"unwatch":["$a"]}""", ActivityWatchSync.pushJson(emptySet(), setOf(a.uppercase().replace("0X", "0x"))))
        assertNull(ActivityWatchSync.pushJson(emptySet(), emptySet()))
    }

    @Test
    fun the_watching_list_is_read_from_a_report_and_not_from_an_error() {
        assertEquals(setOf(a, b), ActivityWatchSync.watchingOf(report(a, b.uppercase().replace("0X", "0x"))))
        assertNull(ActivityWatchSync.watchingOf("""{"error":"chain is paused"}"""))
        assertNull(ActivityWatchSync.watchingOf("not json"))
    }

    @Test
    fun a_sync_keeps_the_engine_list_equal_to_the_watch_tab(): Unit = runBlocking {
        val sync = ActivityWatchSync()
        val pushes = ArrayList<String>()
        var engine = report()
        // No follower on this engine (the Java engine): nothing pushed.
        assertFalse(sync.sync("sepolia", listOf(a), true, { null }, { pushes += it; true }))
        assertTrue(pushes.isEmpty())
        // First sync: the Watch tab's list.
        assertTrue(sync.sync("sepolia", listOf(a, b), true, { engine }, { pushes += it; true }))
        assertEquals("""{"watch":["$a","$b"]}""", pushes.last())
        // An address removed from the tab is dropped, even while the engine reports no list
        // (no anchored head yet): the last push is remembered.
        engine = """{"error":"no anchored head"}"""
        assertTrue(sync.sync("sepolia", listOf(a), true, { engine }, { pushes += it; true }))
        assertEquals("""{"watch":["$a"],"unwatch":["$b"]}""", pushes.last())
        // Not following (a metered network): the list is emptied, including what someone
        // else left there.
        engine = report(a, c)
        assertTrue(sync.sync("sepolia", listOf(a), false, { engine }, { pushes += it; true }))
        assertEquals("""{"unwatch":["$a","$c"]}""", pushes.last())
        // Nothing watched and nothing to drop: no push at all.
        engine = report()
        val before = pushes.size
        assertTrue(sync.sync("sepolia", emptyList(), true, { engine }, { pushes += it; true }))
        assertEquals(before, pushes.size)
        // The engine already watches the target: nothing pushed.
        engine = report(a)
        assertTrue(sync.sync("sepolia", listOf(a), true, { engine }, { pushes += it; true }))
        assertEquals(before, pushes.size)
        engine = report()
        // A refused push (a paused chain) is not remembered as watched.
        assertFalse(sync.sync("sepolia", listOf(b), true, { engine }, { false }))
        // With no list reported, the remembered set decides: only a, from the last
        // accepted push; b was never accepted.
        engine = """{"error":"no anchored head"}"""
        assertTrue(sync.sync("sepolia", emptyList(), true, { engine }, { pushes += it; true }))
        assertEquals("""{"unwatch":["$a"]}""", pushes.last())
    }

    @Test
    fun the_bal_flag_is_read_from_a_report_and_not_from_an_error() {
        assertEquals(true, ActivityWatchSync.balsOf(report()))
        assertEquals(false, ActivityWatchSync.balsOf(report(bals = false)))
        // An engine before ABI 65 says nothing: no BAL assumed.
        assertEquals(false, ActivityWatchSync.balsOf("""{"watching":[]}"""))
        assertNull(ActivityWatchSync.balsOf("""{"error":"chain is paused"}"""))
        assertNull(ActivityWatchSync.balsOf("not json"))
    }

    @Test
    fun nothing_is_pushed_before_the_chains_blocks_commit_to_a_bal(): Unit = runBlocking {
        val sync = ActivityWatchSync()
        val pushes = ArrayList<String>()
        var engine = report(bals = false)
        // Mainnet before Amsterdam: the list stays empty, and nothing is sent.
        assertTrue(sync.sync("mainnet", listOf(a), true, { engine }, { pushes += it; true }))
        assertTrue(pushes.isEmpty())
        // No head yet, and no flag ever seen: still no push.
        engine = """{"error":"no anchored head"}"""
        assertTrue(sync.sync("mainnet", listOf(a), true, { engine }, { pushes += it; true }))
        assertTrue(pushes.isEmpty())
        // The head crosses the fork: the next sync pushes the list by itself.
        engine = report(bals = true)
        assertTrue(sync.sync("mainnet", listOf(a), true, { engine }, { pushes += it; true }))
        assertEquals("""{"watch":["$a"]}""", pushes.last())
        // An error envelope after that keeps the last flag: the edit is still pushed.
        engine = """{"error":"no anchored head"}"""
        assertTrue(sync.sync("mainnet", listOf(a, b), true, { engine }, { pushes += it; true }))
        assertEquals("""{"watch":["$a","$b"]}""", pushes.last())
        // Flags are per network: Gnosis's no does not empty mainnet's list.
        assertTrue(sync.sync("gnosis", listOf(c), true, { report(bals = false) }, { pushes += it; true }))
        assertEquals("""{"watch":["$a","$b"]}""", pushes.last())
        // A chain that reports no BAL (again) is emptied of what was pushed.
        engine = report(a, b, bals = false)
        assertTrue(sync.sync("mainnet", listOf(a, b), true, { engine }, { pushes += it; true }))
        assertEquals("""{"unwatch":["$a","$b"]}""", pushes.last())
    }
}
