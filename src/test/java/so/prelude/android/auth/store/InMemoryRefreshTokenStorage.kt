package so.prelude.android.auth.store

import java.util.concurrent.ConcurrentHashMap

/** In-memory [RefreshTokenStorage] for unit tests, paired with [InMemoryAccessTokenStorage]. */
internal class InMemoryRefreshTokenStorage : RefreshTokenStorage {
    private val rows = ConcurrentHashMap<String, String>()

    override fun read(domain: String): String? = rows[domain]

    override fun write(
        domain: String,
        blob: String,
    ) {
        rows[domain] = blob
    }

    override fun delete(domain: String) {
        rows.remove(domain)
    }
}

/** A [RefreshTokenStorage] that can be told to throw on `read`, `write`, or `delete`. */
internal class FailingRefreshTokenStorage(
    private val inner: RefreshTokenStorage,
) : RefreshTokenStorage {
    var readFailure: Throwable? = null
    var writeFailure: Throwable? = null
    var deleteFailure: Throwable? = null

    override fun read(domain: String): String? {
        readFailure?.let { throw it }
        return inner.read(domain)
    }

    override fun write(
        domain: String,
        blob: String,
    ) {
        writeFailure?.let { throw it }
        inner.write(domain, blob)
    }

    override fun delete(domain: String) {
        deleteFailure?.let { throw it }
        inner.delete(domain)
    }
}
