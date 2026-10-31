/*
 *  This file is part of eduVPN.
 *
 *     eduVPN is free software: you can redistribute it and/or modify
 *     it under the terms of the GNU General Public License as published by
 *     the Free Software Foundation, either version 3 of the License, or
 *     (at your option) any later version.
 *
 *     eduVPN is distributed in the hope that it will be useful,
 *     but WITHOUT ANY WARRANTY without even the implied warranty of
 *     MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *     GNU General Public License for more details.
 *
 *     You should have received a copy of the GNU General Public License
 *     along with eduVPN.  If not, see <http://www.gnu.org/licenses/>.
 */

package nl.eduvpn.app.entity

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class SplitTunnelSettingsTest {

    @Test
    fun `off with no lists is usable`() {
        assertNull(SplitTunnelSettings.OFF.problem())
    }

    @Test
    fun `include only without networks is refused`() {
        val settings = SplitTunnelSettings(mode = SplitTunnelMode.INCLUDE_ONLY)
        assertEquals(SplitTunnelProblem.NO_ROUTES, settings.problem())
    }

    @Test
    fun `exclude without networks is refused`() {
        val settings = SplitTunnelSettings(mode = SplitTunnelMode.EXCLUDE)
        assertEquals(SplitTunnelProblem.NO_ROUTES, settings.problem())
    }

    @Test
    fun `a network which does not parse does not count`() {
        val settings = SplitTunnelSettings(
            mode = SplitTunnelMode.INCLUDE_ONLY,
            routes = listOf("not a network"),
        )
        assertEquals(SplitTunnelProblem.NO_ROUTES, settings.problem())
    }

    @Test
    fun `include only with a network is usable`() {
        val settings = SplitTunnelSettings(
            mode = SplitTunnelMode.INCLUDE_ONLY,
            routes = listOf("10.0.0.0/8"),
        )
        assertNull(settings.problem())
    }

    /**
     * The combination the user is most likely to want: one application on the full tunnel,
     * everything else straight out. It needs no networks at all.
     */
    @Test
    fun `app allow-list without a network mode is usable`() {
        val settings = SplitTunnelSettings(
            mode = SplitTunnelMode.OFF,
            appMode = SplitTunnelAppMode.ONLY,
            apps = listOf("com.example.app"),
        )
        assertNull(settings.problem())
    }

    @Test
    fun `app allow-list without apps is refused`() {
        val settings = SplitTunnelSettings(appMode = SplitTunnelAppMode.ONLY)
        assertEquals(SplitTunnelProblem.NO_APPS, settings.problem())
    }

    @Test
    fun `app bypass-list without apps is usable`() {
        val settings = SplitTunnelSettings(appMode = SplitTunnelAppMode.BYPASS)
        assertNull(settings.problem())
    }

    /** The missing networks are reported first: they break connectivity, the apps do not. */
    @Test
    fun `missing networks outrank missing apps`() {
        val settings = SplitTunnelSettings(
            mode = SplitTunnelMode.INCLUDE_ONLY,
            appMode = SplitTunnelAppMode.ONLY,
        )
        assertEquals(SplitTunnelProblem.NO_ROUTES, settings.problem())
    }
}
