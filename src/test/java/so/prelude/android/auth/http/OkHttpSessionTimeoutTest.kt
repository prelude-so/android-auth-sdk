package so.prelude.android.auth.http

import org.junit.Assert.assertEquals
import org.junit.Test
import kotlin.time.Duration.Companion.seconds
import kotlin.time.toJavaDuration

/**
 * `timeout` passed to the public [PreludeAuthClient] constructor must
 * reach the underlying [OkHttpClient].
 */
class OkHttpSessionTimeoutTest {
    @Test
    fun defaultClient_appliesTimeoutToEveryPhase() {
        val timeout = 7.seconds
        val client = OkHttpSession.defaultClient(InMemoryCookieJar(), timeout)

        val expectedMs = timeout.toJavaDuration().toMillis().toInt()
        assertEquals(expectedMs, client.connectTimeoutMillis)
        assertEquals(expectedMs, client.readTimeoutMillis)
        assertEquals(expectedMs, client.writeTimeoutMillis)
        assertEquals(expectedMs, client.callTimeoutMillis)
    }
}
