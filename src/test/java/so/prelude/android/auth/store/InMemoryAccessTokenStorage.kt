package so.prelude.android.auth.store

import java.util.concurrent.ConcurrentHashMap

/**
 * In-memory [AccessTokenStorage] for unit tests: plain JUnit has no
 * [android.content.Context] for the SharedPreferences-backed one.
 *
 * Not concurrency-safe at the read-modify-write level: the cache holds a lock
 * across the mutation, so per-call atomicity is enough.
 */
internal class InMemoryAccessTokenStorage : AccessTokenStorage {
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

/** An [AccessTokenStorage] that counts read calls, to assert the hot path stays in memory. */
internal class CountingAccessTokenStorage(
    private val inner: AccessTokenStorage,
) : AccessTokenStorage {
    var readCount: Int = 0
        private set

    override fun read(domain: String): String? {
        readCount += 1
        return inner.read(domain)
    }

    override fun write(
        domain: String,
        blob: String,
    ) = inner.write(domain, blob)

    override fun delete(domain: String) = inner.delete(domain)
}

/**
 * An [AccessTokenStorage] that can be told to throw on `write` or `delete`,
 * for ordering-invariant tests. Overrides are sticky so tests can flip them on
 * between setup and the operation under test.
 */
internal class FailingAccessTokenStorage(
    private val inner: AccessTokenStorage,
) : AccessTokenStorage {
    var writeFailure: Throwable? = null
    var deleteFailure: Throwable? = null
    var readFailure: Throwable? = null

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
