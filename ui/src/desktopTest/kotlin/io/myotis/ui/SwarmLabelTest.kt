package io.myotis.ui

import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * The Status tab's "Swarm" row: which data is read from Swarm first, and whether the
 * Swarm node can be asked, with its own peers named apart from the chain's.
 */
class SwarmLabelTest {

    @Test
    fun `every dataset off is off, whatever the node`() {
        assertEquals("off", swarmLabel(false, false, false, false, "ready", 24))
        assertEquals("off", swarmLabel(false, false, false, false, "off", 0))
    }

    @Test
    fun `the datasets that are on are named in the engine's order`() {
        assertEquals(
            "state, light client, blocks, transactions first; node ready (24 Swarm peers)",
            swarmLabel(true, true, true, true, "ready", 24),
        )
        assertEquals("blocks first; node ready (1 Swarm peer)", swarmLabel(false, false, true, false, "ready", 1))
    }

    @Test
    fun `a node that cannot be asked says who is asked instead`() {
        assertEquals(
            "state first; node starting (2 Swarm peers); the chain's peers are asked meanwhile",
            swarmLabel(true, false, false, false, "starting", 2),
        )
        assertEquals("state first; node not running; the chain's peers are asked", swarmLabel(true, false, false, false, "off", 0))
        assertEquals("state first; not under Tor; the chain's peers are asked", swarmLabel(true, false, false, false, "tor", 0))
    }

    @Test
    fun `a node state of a newer engine is shown as it is`() {
        assertEquals("state first; node resting", swarmLabel(true, false, false, false, "resting", 0))
    }
}
