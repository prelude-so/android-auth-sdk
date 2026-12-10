package so.prelude.android.auth.http

import okhttp3.Cookie
import okhttp3.CookieJar
import okhttp3.HttpUrl
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/**
 * Process-lifetime [CookieJar] used by the default [OkHttpSession].
 *
 * Required for the OTP login flow: `POST /v1/session/otp` sets a
 * `verification` cookie that `POST /v1/session/otp/check` reads to identify the
 * in-flight challenge. OkHttp's default [CookieJar.NO_COOKIES] drops it and
 * turns the second hop into a 401.
 *
 * Cookies are partitioned by host, replaced by name on save, pruned lazily when
 * expired, and filtered on load via [Cookie.matches]. Memory only: the
 * verification cookie is short-lived and tied to one login attempt.
 */
internal class InMemoryCookieJar : CookieJar {
    private val byHost = ConcurrentHashMap<String, MutableList<Cookie>>()

    // One lock per host bucket, serializing the de-dup + prune
    // read-modify-write in `saveFromResponse`.
    private val locks = ConcurrentHashMap<String, ReentrantLock>()

    override fun saveFromResponse(
        url: HttpUrl,
        cookies: List<Cookie>,
    ) {
        if (cookies.isEmpty()) return

        val host = url.host
        // `computeIfAbsent` is atomic on `ConcurrentHashMap`; Kotlin's
        // `getOrPut` is not, so a racer could end up with a detached
        // bucket + lock pair whose writes are silently lost.
        val bucket = byHost.computeIfAbsent(host) { mutableListOf() }
        val lock = locks.computeIfAbsent(host) { ReentrantLock() }
        lock.withLock {
            val now = System.currentTimeMillis()
            cookies.forEach { incoming ->
                bucket.removeAll { it.name == incoming.name }
                if (incoming.expiresAt > now) {
                    bucket.add(incoming)
                }
            }
            bucket.removeAll { it.expiresAt <= now }
        }
    }

    override fun loadForRequest(url: HttpUrl): List<Cookie> {
        val bucket = byHost[url.host] ?: return emptyList()
        val lock = locks[url.host] ?: return emptyList()
        return lock.withLock {
            bucket.filter { it.matches(url) }.toList()
        }
    }

    /**
     * Wipe every cookie scoped to [host], so a logout / revoke leaves no
     * server-set markers (e.g. `verification`, `did`) for the next login.
     * A host with no bucket is a no-op.
     */
    internal fun clear(host: String) {
        val lock = locks[host] ?: return
        lock.withLock { byHost[host]?.clear() }
    }
}
