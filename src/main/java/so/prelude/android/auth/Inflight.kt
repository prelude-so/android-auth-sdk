package so.prelude.android.auth

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/**
 * Coalesces concurrent callers onto a single in-flight task — the
 * "single-flight" pattern.
 *
 * Concurrent callers of [runOrJoin] share one [Deferred]; the
 * in-flight slot is cleared inside the task's `finally`, so a later
 * caller never re-awaits a settled task (which would propagate a stale
 * error).
 *
 * Refresh tokens are single-use, so two concurrent refreshes would
 * trigger a server-side revocation cascade.
 *
 * @param scope owns the unstructured task. Decoupling from the
 *   triggering caller's coroutine means a cancelled caller doesn't
 *   take the in-flight task down — concurrent waiters still receive
 *   the result and any persistence side-effects still land.
 *   `SupervisorJob` so a thrown task doesn't poison the scope.
 *   `Dispatchers.IO` because the refresh path performs blocking
 *   SharedPreferences reads/writes around the network call.
 */
internal class Inflight<T>(
    private val scope: CoroutineScope =
        CoroutineScope(SupervisorJob() + Dispatchers.IO),
) {
    private val mutex = Mutex()
    private var current: Deferred<T>? = null

    /**
     * Run [block] if no task is in flight, otherwise join the
     * existing one. Both paths await the same [Deferred] and so
     * surface the same result or exception.
     *
     * [precheck] runs under the mutex before the dedup decision, so a
     * value that arrived while the caller was queued for the lock
     * (e.g. another caller just finished and populated a shared cache)
     * short-circuits without spinning up a redundant task. Returning
     * `null` falls through to the dedup path.
     */
    suspend fun runOrJoin(
        precheck: () -> T? = { null },
        block: suspend () -> T,
    ): T {
        val task =
            mutex.withLock {
                precheck()?.let { return it }
                current ?: start(block)
            }
        return task.await()
    }

    /**
     * Await the in-flight task if one exists, otherwise return
     * immediately. Never starts a new task and swallows any failure
     * of the in-flight one.
     *
     * Used by `logout()` to wait for an in-flight refresh before
     * snapshotting the refresh token, which must be the post-rotation
     * value or `/revoke` signs with a retired token.
     */
    suspend fun joinIfRunning() {
        val task = mutex.withLock { current }
        if (task != null) {
            try {
                task.await()
            } catch (e: CancellationException) {
                throw e
            } catch (_: Throwable) {
                // Drained for side-effects only.
            }
        }
    }

    /**
     * Drain any in-flight task, then install [block] as the new
     * in-flight task and return its result. Concurrent callers of
     * [runOrJoin] arriving while [block] runs join it.
     *
     * Used by the step-up post-completion refresh: a vanilla
     * `refresh()` in the slot would mint an *unscoped* access token,
     * so step-up waits for it to settle and installs its scoped
     * refresh instead.
     *
     * Loops until the installation wins: a sibling can start a new
     * task between observing the slot empty and taking the lock.
     */
    suspend fun replace(block: suspend () -> T): T {
        while (true) {
            val existing = mutex.withLock { current }
            if (existing != null) {
                try {
                    existing.await()
                } catch (e: CancellationException) {
                    throw e
                } catch (_: Throwable) {
                    // Drained for side-effects only.
                }
                continue
            }
            val installed =
                mutex.withLock {
                    if (current == null) start(block) else null
                }
            if (installed != null) return installed.await()
        }
    }

    /**
     * Caller MUST hold [mutex]. The slot is cleared inside the task's
     * `finally`, before the [Deferred] transitions to completed — what
     * makes [runOrJoin] safe against latching a stale failure in the
     * slot.
     */
    private fun start(block: suspend () -> T): Deferred<T> {
        lateinit var task: Deferred<T>
        task =
            scope.async {
                try {
                    block()
                } finally {
                    // [NonCancellable] is load-bearing: the block may raise
                    // [CancellationException], and a suspension inside
                    // [Mutex.withLock] would then re-throw before [current]
                    // is cleared, latching the cancelled deferred in the slot.
                    withContext(NonCancellable) {
                        mutex.withLock {
                            if (current === task) current = null
                        }
                    }
                }
            }
        current = task
        return task
    }
}
