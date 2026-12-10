package so.prelude.android.auth.http

import okhttp3.OkHttpClient
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.net.InetAddress
import java.net.Socket
import javax.net.ssl.HandshakeCompletedListener
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLSession
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

class PostQuantumTlsTest {
    @Test
    fun `sets the named groups on any host`() {
        val getNamedGroups = namedGroupsGetterOrSkip()
        val factory = NamedGroupsSocketFactory(FakeSocketFactory(), NamedGroupsMode.PLATFORM_API)

        for (host in listOf("api.prelude.dev", "api.orange.com")) {
            val socket = factory.createSocket(Socket(), host, 443, true)

            assertEquals(PostQuantumTls.NAMED_GROUPS, groupsOf(getNamedGroups, socket as SSLSocket))
        }
    }

    @Test
    fun `sets the named groups when the host name is given directly`() {
        val getNamedGroups = namedGroupsGetterOrSkip()
        val factory = NamedGroupsSocketFactory(FakeSocketFactory(), NamedGroupsMode.PLATFORM_API)

        val socket = factory.createSocket("api.prelude.dev", 443)

        assertEquals(PostQuantumTls.NAMED_GROUPS, groupsOf(getNamedGroups, socket as SSLSocket))
    }

    @Test
    fun `returns the socket of the delegate`() {
        val delegate = FakeSocketFactory()
        val factory = NamedGroupsSocketFactory(delegate, NamedGroupsMode.PLATFORM_API)

        val socket = factory.createSocket(Socket(), "api.prelude.dev", 443, true)

        assertSame(delegate.lastSocket, socket)
    }

    @Test
    fun `passes the named groups to a module that reads them from the parameters`() {
        val socket = UpdatedModuleSocket()
        val factory = NamedGroupsSocketFactory(FakeSocketFactory { socket }, NamedGroupsMode.PARAMETERS_SUBCLASS)

        factory.createSocket(Socket(), "api.prelude.dev", 443, true)

        assertEquals(PostQuantumTls.NAMED_GROUPS, socket.groups?.toList())
    }

    @Test
    fun `passes the named groups to every host in the parameters mode`() {
        val socket = UpdatedModuleSocket()
        val factory = NamedGroupsSocketFactory(FakeSocketFactory { socket }, NamedGroupsMode.PARAMETERS_SUBCLASS)

        factory.createSocket(Socket(), "api.orange.com", 443, true)

        assertEquals(PostQuantumTls.NAMED_GROUPS, socket.groups?.toList())
    }

    @Test
    fun `does nothing in the none mode`() {
        val socket = UpdatedModuleSocket()
        val factory = NamedGroupsSocketFactory(FakeSocketFactory { socket }, NamedGroupsMode.NONE)

        factory.createSocket(Socket(), "api.prelude.dev", 443, true)

        assertFalse(socket.parametersSet)
    }

    @Test
    fun `detects the platform API when a setter is given`() {
        val setter = SSLParameters::class.java.getMethod("getCipherSuites")

        val mode = PostQuantumTls.detectMode({ FakeSocketFactory { OldModuleSocket() } }, setter)

        assertEquals(NamedGroupsMode.PLATFORM_API, mode)
    }

    @Test
    fun `detects a module that reads the groups from the parameters`() {
        val mode = PostQuantumTls.detectMode({ FakeSocketFactory { UpdatedModuleSocket() } }, null)

        assertEquals(NamedGroupsMode.PARAMETERS_SUBCLASS, mode)
    }

    @Test
    fun `detects a module that ignores the parameters subclass`() {
        val mode = PostQuantumTls.detectMode({ FakeSocketFactory { OldModuleSocket() } }, null)

        assertEquals(NamedGroupsMode.NONE, mode)
    }

    @Test
    fun `detects no support when the socket cannot be created`() {
        val mode = PostQuantumTls.detectMode({ FakeSocketFactory { error("no socket") } }, null)

        assertEquals(NamedGroupsMode.NONE, mode)
    }

    @Test
    fun `detects no support for a plain socket`() {
        val mode = PostQuantumTls.detectMode({ FakeSocketFactory { Socket() } }, null)

        assertEquals(NamedGroupsMode.NONE, mode)
    }

    @Test
    fun `closes the socket used for detection`() {
        val socket = UpdatedModuleSocket()

        PostQuantumTls.detectMode({ FakeSocketFactory { socket } }, null)

        assertTrue(socket.isClosed)
    }

    @Test
    fun `copies the settings of the source parameters`() {
        val source =
            SSLParameters(arrayOf("TLS_AES_128_GCM_SHA256"), arrayOf("TLSv1.3")).apply {
                serverNames = listOf(SNIHostName("api.prelude.dev"))
                endpointIdentificationAlgorithm = "HTTPS"
            }

        val copy = NamedGroupsParameters(source)

        assertArrayEquals(source.cipherSuites, copy.cipherSuites)
        assertArrayEquals(source.protocols, copy.protocols)
        assertEquals(source.serverNames, copy.serverNames)
        assertEquals("HTTPS", copy.endpointIdentificationAlgorithm)
    }

    @Test
    fun `keeps empty server names empty`() {
        val copy = NamedGroupsParameters(SSLParameters())

        assertNull(copy.serverNames)
    }

    @Test
    fun `does not install a socket factory in the none mode`() {
        val builder = OkHttpClient.Builder()

        PostQuantumTls.install(builder, mode = NamedGroupsMode.NONE)

        assertFalse(builder.build().sslSocketFactory is NamedGroupsSocketFactory)
    }

    @Test
    fun `installs a socket factory`() {
        val builder = OkHttpClient.Builder()

        PostQuantumTls.install(builder, mode = NamedGroupsMode.PARAMETERS_SUBCLASS)

        assertTrue(builder.build().sslSocketFactory is NamedGroupsSocketFactory)
    }

    private fun namedGroupsGetterOrSkip() =
        runCatching { SSLParameters::class.java.getMethod("getNamedGroups") }
            .also { assumeTrue("SSLParameters.getNamedGroups is not available", it.isSuccess) }
            .getOrThrow()

    private fun groupsOf(
        getNamedGroups: java.lang.reflect.Method,
        socket: SSLSocket,
    ): List<String>? = (getNamedGroups.invoke(socket.sslParameters) as Array<*>?)?.map { it as String }

    private class FakeSocketFactory(
        private val create: () -> Socket = { SSLContext.getDefault().socketFactory.createSocket() },
    ) : SSLSocketFactory() {
        var lastSocket: Socket? = null

        private fun next(): Socket = create().also { lastSocket = it }

        override fun getDefaultCipherSuites(): Array<String> = emptyArray()

        override fun getSupportedCipherSuites(): Array<String> = emptyArray()

        override fun createSocket(): Socket = next()

        override fun createSocket(
            s: Socket?,
            host: String?,
            port: Int,
            autoClose: Boolean,
        ): Socket = next()

        override fun createSocket(
            host: String?,
            port: Int,
        ): Socket = next()

        override fun createSocket(
            host: String?,
            port: Int,
            localHost: InetAddress?,
            localPort: Int,
        ): Socket = next()

        override fun createSocket(
            host: InetAddress?,
            port: Int,
        ): Socket = next()

        override fun createSocket(
            address: InetAddress?,
            port: Int,
            localAddress: InetAddress?,
            localPort: Int,
        ): Socket = next()
    }

    private abstract class FakeSslSocket : SSLSocket() {
        var parametersSet = false
        private val suites = arrayOf<String>()

        override fun getSupportedCipherSuites(): Array<String> = suites

        override fun getEnabledCipherSuites(): Array<String> = suites

        override fun setEnabledCipherSuites(suites: Array<String>?) = Unit

        override fun getSupportedProtocols(): Array<String> = emptyArray()

        override fun getEnabledProtocols(): Array<String> = emptyArray()

        override fun setEnabledProtocols(protocols: Array<String>?) = Unit

        override fun getSession(): SSLSession = throw UnsupportedOperationException()

        override fun addHandshakeCompletedListener(listener: HandshakeCompletedListener?) = Unit

        override fun removeHandshakeCompletedListener(listener: HandshakeCompletedListener?) = Unit

        override fun startHandshake() = Unit

        override fun setUseClientMode(mode: Boolean) = Unit

        override fun getUseClientMode(): Boolean = true

        override fun setNeedClientAuth(need: Boolean) = Unit

        override fun getNeedClientAuth(): Boolean = false

        override fun setWantClientAuth(want: Boolean) = Unit

        override fun getWantClientAuth(): Boolean = false

        override fun setEnableSessionCreation(flag: Boolean) = Unit

        override fun getEnableSessionCreation(): Boolean = true

        override fun getSSLParameters(): SSLParameters = SSLParameters(arrayOf("TLS_AES_128_GCM_SHA256"), arrayOf("TLSv1.3"))
    }

    // Models a system TLS module that looks up getNamedGroups by name.
    private class UpdatedModuleSocket : FakeSslSocket() {
        var groups: Array<*>? = null

        override fun setSSLParameters(params: SSLParameters) {
            parametersSet = true
            groups = params.javaClass.getMethod("getNamedGroups").invoke(params) as Array<*>?
        }
    }

    // Models a system TLS module that never reads the group list.
    private class OldModuleSocket : FakeSslSocket() {
        override fun setSSLParameters(params: SSLParameters) {
            parametersSet = true
        }
    }
}
