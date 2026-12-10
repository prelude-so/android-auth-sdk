package so.prelude.android.auth.http

import okhttp3.OkHttpClient
import java.lang.reflect.Method
import java.net.InetAddress
import java.net.Socket
import java.security.KeyStore
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

internal enum class NamedGroupsMode { NONE, PLATFORM_API, PARAMETERS_SUBCLASS }

/** Carries the group list to platform TLS modules that look up `getNamedGroups` by name. */
internal class NamedGroupsParameters(
    source: SSLParameters,
) : SSLParameters() {
    var wasRead = false
        private set

    init {
        cipherSuites = source.cipherSuites
        protocols = source.protocols
        wantClientAuth = source.wantClientAuth
        // Each of the two setters clears the other flag, so the order matters.
        if (source.needClientAuth) needClientAuth = true
        algorithmConstraints = source.algorithmConstraints
        endpointIdentificationAlgorithm = source.endpointIdentificationAlgorithm
        useCipherSuitesOrder = source.useCipherSuitesOrder
        source.serverNames?.let { serverNames = it }
        source.sniMatchers?.let { sniMatchers = it }
        try {
            applicationProtocols = source.applicationProtocols
        } catch (_: Exception) {
            // Not available on this platform version.
        } catch (_: LinkageError) {
            // Same as above.
        }
    }

    // Not an override while compileSdk is below 37. Kept by consumer-rules.pro.
    fun getNamedGroups(): Array<String> {
        wasRead = true
        return PostQuantumTls.NAMED_GROUPS.toTypedArray()
    }
}

/**
 * Offers the post-quantum hybrid TLS group X25519MLKEM768 on every connection of the client.
 * On Android 17 (API 37) the group is set through the platform API. On older versions it is
 * set when the system TLS module reads the list from the parameters object; otherwise nothing
 * changes.
 * Duplicates `so.prelude.android.sdk.request.PostQuantumTls`: `:auth` cannot see that module's internals.
 */
internal object PostQuantumTls {
    val NAMED_GROUPS: List<String> = listOf("X25519MLKEM768", "X25519", "secp256r1", "secp384r1")

    private val setNamedGroups by lazy {
        try {
            SSLParameters::class.java.getMethod("setNamedGroups", Array<String>::class.java)
        } catch (_: Exception) {
            null
        } catch (_: LinkageError) {
            null
        }
    }

    private val mode by lazy { detectMode({ SSLContext.getInstance("TLS").apply { init(null, null, null) }.socketFactory }) }

    /**
     * Finds out how this platform takes the group list, using an unconnected socket of the factory
     * that [factory] returns. [factory] is not called when [platformSetter] is present.
     */
    internal fun detectMode(
        factory: () -> SSLSocketFactory,
        platformSetter: Method? = setNamedGroups,
    ): NamedGroupsMode {
        if (platformSetter != null) return NamedGroupsMode.PLATFORM_API
        var socket: Socket? = null
        return try {
            socket = factory().createSocket()
            if (socket !is SSLSocket) return NamedGroupsMode.NONE
            val params = NamedGroupsParameters(socket.sslParameters)
            socket.sslParameters = params
            if (params.wasRead) NamedGroupsMode.PARAMETERS_SUBCLASS else NamedGroupsMode.NONE
        } catch (_: Exception) {
            NamedGroupsMode.NONE
        } catch (_: LinkageError) {
            NamedGroupsMode.NONE
        } finally {
            runCatching { socket?.close() }
        }
    }

    /**
     * Installs the named groups on [builder]. [sslSocketFactory] and [trustManager] are the pair
     * the caller already uses, or null for the platform default. Never throws.
     */
    fun install(
        builder: OkHttpClient.Builder,
        sslSocketFactory: SSLSocketFactory? = null,
        trustManager: X509TrustManager? = null,
        mode: NamedGroupsMode? = null,
    ) {
        val resolved = mode ?: this.mode
        if (resolved == NamedGroupsMode.NONE) return
        try {
            val tm = trustManager ?: platformTrustManager()
            val base =
                sslSocketFactory
                    ?: SSLContext
                        .getInstance("TLS")
                        .apply { init(null, arrayOf(tm), null) }
                        .socketFactory
            builder.sslSocketFactory(NamedGroupsSocketFactory(base, resolved), tm)
        } catch (_: Exception) {
            // The builder keeps its platform default.
        }
    }

    internal fun applyNamedGroups(
        socket: Socket,
        mode: NamedGroupsMode,
    ) {
        try {
            if (socket !is SSLSocket) return
            when (mode) {
                NamedGroupsMode.PLATFORM_API -> {
                    val method = setNamedGroups ?: return
                    val params = socket.sslParameters
                    method.invoke(params, NAMED_GROUPS.toTypedArray())
                    socket.sslParameters = params
                }

                NamedGroupsMode.PARAMETERS_SUBCLASS -> {
                    socket.sslParameters = NamedGroupsParameters(socket.sslParameters)
                }

                NamedGroupsMode.NONE -> {}
            }
        } catch (_: Exception) {
            // A request without the groups still works.
        } catch (_: LinkageError) {
            // Same as above.
        }
    }

    private fun platformTrustManager(): X509TrustManager {
        val factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
        factory.init(null as KeyStore?)
        return factory.trustManagers.filterIsInstance<X509TrustManager>().first()
    }
}

/**
 * Applies [PostQuantumTls.NAMED_GROUPS] to sockets created for a host name. The delegate's
 * socket is returned as is, because OkHttp needs the platform socket class for ALPN.
 */
internal class NamedGroupsSocketFactory(
    private val delegate: SSLSocketFactory,
    private val mode: NamedGroupsMode,
) : SSLSocketFactory() {
    override fun getDefaultCipherSuites(): Array<String> = delegate.defaultCipherSuites

    override fun getSupportedCipherSuites(): Array<String> = delegate.supportedCipherSuites

    override fun createSocket(): Socket = delegate.createSocket()

    override fun createSocket(
        s: Socket,
        host: String?,
        port: Int,
        autoClose: Boolean,
    ): Socket = delegate.createSocket(s, host, port, autoClose).also { PostQuantumTls.applyNamedGroups(it, mode) }

    override fun createSocket(
        host: String?,
        port: Int,
    ): Socket = delegate.createSocket(host, port).also { PostQuantumTls.applyNamedGroups(it, mode) }

    override fun createSocket(
        host: String?,
        port: Int,
        localHost: InetAddress?,
        localPort: Int,
    ): Socket = delegate.createSocket(host, port, localHost, localPort).also { PostQuantumTls.applyNamedGroups(it, mode) }

    override fun createSocket(
        host: InetAddress?,
        port: Int,
    ): Socket = delegate.createSocket(host, port)

    override fun createSocket(
        address: InetAddress?,
        port: Int,
        localAddress: InetAddress?,
        localPort: Int,
    ): Socket = delegate.createSocket(address, port, localAddress, localPort)
}
