package io.myotis.desktop

import io.myotis.api.MyotisEngine
import io.myotis.api.NetworkInfo
import io.myotis.engines.Engines
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.lang.reflect.Proxy
import java.nio.file.Path

/**
 * "Read from Swarm first" on desktop: what is pushed to the engine, and what happens to
 * the stored preference when the engine refuses or the engine choice changes.
 */
class DesktopSwarmSettingsTest {

    private val nets = listOf(NetworkInfo("mainnet", "Ethereum Mainnet", 1, true, 30303, 9000, 8545, 1606824023, 12))
    private val on = """{"state":true,"lightClient":true,"blocks":true,"transactions":true}"""

    /** An engine that records every push and answers it with [answer]. */
    private class Pushes(val answer: (String) -> String?) {
        val seen = ArrayList<String>()
        val engine: MyotisEngine = Proxy.newProxyInstance(
            MyotisEngine::class.java.classLoader,
            arrayOf(MyotisEngine::class.java),
        ) { _, method, args ->
            when (method.name) {
                "setSwarmSettingsJson" -> (args[0] as String).let { seen.add(it); answer(it) }
                "availableNetworks" -> emptyList<NetworkInfo>()
                "toString" -> "fake engine"
                "hashCode" -> 0
                "equals" -> false
                else -> null
            }
        } as MyotisEngine
    }

    private fun controller(dir: Path, pushes: Pushes): Pair<DesktopNodeController, DesktopSettings> {
        val settings = DesktopSettings(nets, dir.resolve("settings.properties"))
        return DesktopNodeController(dir, settings, pushes.engine) to settings
    }

    @AfterEach
    fun reset() {
        Engines.select("auto")
    }

    @Test
    fun `the preference is pushed as it is and the row is offered`(@TempDir dir: Path) {
        Engines.select("auto")
        val pushes = Pushes { "{}" }
        val (c, settings) = controller(dir, pushes)
        c.applySwarmSettings()
        settings.setSwarmFirst(false)
        c.applySwarmSettings()
        settings.setSwarmFirst(true)
        var shown: Boolean? = null
        c.applySwarmSettings { shown = it }
        assertEquals(listOf(on, "{}", on), pushes.seen, "on until the user turns it off")
        assertTrue(c.supportsSwarm)
        assertEquals(true, shown)
        assertTrue(settings.swarmFirst())
    }

    @Test
    fun `a refusal by the engine shows the switch off and keeps the preference`(@TempDir dir: Path) {
        Engines.select("auto")
        // A Rust build without the reader: all-off is taken, the datasets are refused.
        val pushes = Pushes { json -> if (json == "{}") "{}" else MyotisEngine.SWARM_SETTINGS_REFUSED }
        val (c, settings) = controller(dir, pushes)
        settings.setSwarmFirst(true)
        var shown: Boolean? = null
        c.applySwarmSettings { shown = it }
        assertTrue(settings.swarmFirst(), "a build with the reader reads from Swarm again")
        assertEquals(false, shown)
        assertFalse(c.supportsSwarm)
    }

    @Test
    fun `an engine that cannot be asked changes nothing stored`(@TempDir dir: Path) {
        Engines.select("auto")
        val pushes = Pushes { throw IllegalStateException("no native library") }
        val (c, settings) = controller(dir, pushes)
        settings.setSwarmFirst(true)
        c.applySwarmSettings()
        assertTrue(settings.swarmFirst())
        assertFalse(c.supportsSwarm)
    }

    @Test
    fun `a detour through the Java engine keeps the preference and pushes it again`(@TempDir dir: Path) {
        Engines.select("auto")
        val pushes = Pushes { "{}" }
        val (c, settings) = controller(dir, pushes)
        settings.setSwarmFirst(true)
        c.applySwarmSettings()
        // Prefer Java on: the serving engine is told to read nothing, and nothing else
        // is pushed while Java is the choice.
        settings.setPreferJavaEngine(true)
        c.applyEngineChoice()
        c.applySwarmSettings()
        assertEquals(listOf(on, "{}"), pushes.seen)
        assertTrue(settings.swarmFirst(), "the stored preference survives the Java engine")
        assertTrue(c.supportsSwarm, "the row stays, disabled by the screen")
        // And back: the kept preference is pushed again.
        settings.setPreferJavaEngine(false)
        c.applyEngineChoice()
        assertEquals(listOf(on, "{}", on), pushes.seen)
        assertTrue(settings.swarmFirst())
    }

    @Test
    fun `a launch under the Java engine pushes nothing and keeps the preference`(@TempDir dir: Path) {
        Engines.select("java")
        val pushes = Pushes { MyotisEngine.SWARM_SETTINGS_REFUSED }
        val (c, settings) = controller(dir, pushes)
        settings.setSwarmFirst(true)
        c.applySwarmSettings()
        assertTrue(pushes.seen.isEmpty())
        assertTrue(settings.swarmFirst())
        assertFalse(c.supportsSwarm, "nothing is known about the Rust engine in this run")
    }
}
