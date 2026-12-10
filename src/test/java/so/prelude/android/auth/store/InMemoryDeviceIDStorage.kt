package so.prelude.android.auth.store

import java.util.concurrent.ConcurrentHashMap

/** In-memory [DeviceIDStorage] for unit tests, parallel to [InMemoryRefreshTokenStorage]. */
internal class InMemoryDeviceIDStorage : DeviceIDStorage {
    private val rows = ConcurrentHashMap<String, String>()

    override fun read(domain: String): String? = rows[domain]

    override fun write(
        domain: String,
        value: String,
    ) {
        rows[domain] = value
    }
}

/** A [DeviceIDStorage] that can be told to throw on `read` or `write`, parallel to [FailingRefreshTokenStorage]. */
internal class FailingDeviceIDStorage(
    private val inner: DeviceIDStorage = InMemoryDeviceIDStorage(),
) : DeviceIDStorage {
    var readFailure: Throwable? = null
    var writeFailure: Throwable? = null

    override fun read(domain: String): String? {
        readFailure?.let { throw it }
        return inner.read(domain)
    }

    override fun write(
        domain: String,
        value: String,
    ) {
        writeFailure?.let { throw it }
        inner.write(domain, value)
    }
}
