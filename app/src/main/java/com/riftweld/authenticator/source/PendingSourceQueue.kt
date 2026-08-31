package com.riftweld.authenticator.source

import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper
import com.riftweld.authenticator.model.SourceCandidate
import com.riftweld.authenticator.security.SecureStore

/**
 * Transactional encrypted hand-off for source events observed while the
 * gateway or service is unavailable.  SQLite stores only encrypted payloads;
 * the OTP-bearing source body is never present as plaintext on disk.
 */
class PendingSourceQueue(
    context: Context,
    private val secureStore: SecureStore = SecureStore(context.applicationContext),
) : SQLiteOpenHelper(
    context.applicationContext,
    DATABASE_NAME,
    null,
    DATABASE_VERSION,
) {
    init {
        migrateLegacyJsonQueue()
    }

    override fun onCreate(database: SQLiteDatabase) {
        database.execSQL(
            """
            CREATE TABLE pending_sources (
                queue_key TEXT PRIMARY KEY NOT NULL,
                source_event_id TEXT NOT NULL,
                payload_fingerprint TEXT NOT NULL,
                payload_ciphertext TEXT NOT NULL,
                queued_at INTEGER NOT NULL,
                next_attempt_at INTEGER NOT NULL,
                retry_count INTEGER NOT NULL DEFAULT 0,
                UNIQUE(source_event_id, payload_fingerprint)
            )
            """.trimIndent(),
        )
        createIndexes(database)
    }

    override fun onUpgrade(database: SQLiteDatabase, oldVersion: Int, newVersion: Int) {
        if (oldVersion < 2) {
            // The original table keyed rows only by source_event_id. Rebuild
            // it so two same-ID/content variants can coexist and reach the
            // event ledger as an explicit collision. Existing payloads stay
            // encrypted during the migration.
            database.execSQL(
                """
                CREATE TABLE pending_sources_v2 (
                    queue_key TEXT PRIMARY KEY NOT NULL,
                    source_event_id TEXT NOT NULL,
                    payload_fingerprint TEXT NOT NULL,
                    payload_ciphertext TEXT NOT NULL,
                    queued_at INTEGER NOT NULL,
                    next_attempt_at INTEGER NOT NULL,
                    retry_count INTEGER NOT NULL DEFAULT 0,
                    UNIQUE(source_event_id, payload_fingerprint)
                )
                """.trimIndent(),
            )
            database.query(
                "pending_sources",
                arrayOf("source_event_id", "payload_ciphertext", "queued_at", "next_attempt_at", "retry_count"),
                null,
                null,
                null,
                null,
                null,
            ).use { cursor ->
                while (cursor.moveToNext()) {
                    val legacyEventId = cursor.getString(0)
                    val ciphertext = cursor.getString(1)
                    val source = secureStore.decrypt(ciphertext)?.let(SourceCandidateCodec::decode)
                    val eventId = source?.sourceEventId ?: legacyEventId
                    val payloadFingerprint = source?.let(::payloadFingerprint)
                        ?: secureStore.fingerprint("legacy-ciphertext|$ciphertext")
                    database.insertWithOnConflict(
                        "pending_sources_v2",
                        null,
                        ContentValues().apply {
                            put("queue_key", payloadFingerprint)
                            put("source_event_id", eventId)
                            put("payload_fingerprint", payloadFingerprint)
                            put("payload_ciphertext", ciphertext)
                            put("queued_at", cursor.getLong(2))
                            put("next_attempt_at", cursor.getLong(3))
                            put("retry_count", cursor.getInt(4))
                        },
                        SQLiteDatabase.CONFLICT_IGNORE,
                    )
                }
            }
            database.execSQL("DROP TABLE pending_sources")
            database.execSQL("ALTER TABLE pending_sources_v2 RENAME TO pending_sources")
            createIndexes(database)
        }
    }

    /** Returns false rather than evicting data when the bounded queue is full. */
    fun enqueue(source: SourceCandidate): Boolean {
        if (source.sourceEventId.isBlank() || source.sourceEventId.length > MAX_EVENT_ID_CHARS ||
            source.body.length > MAX_BODY_CHARS
        ) return false
        val encoded = runCatching { secureStore.encrypt(SourceCandidateCodec.encode(source)) }.getOrNull()
            ?: return false
        val payloadFingerprint = payloadFingerprint(source)
        val database = writableDatabase
        var inserted = false
        synchronized(DB_LOCK) {
            database.beginTransaction()
            try {
                purgeExpired(database, System.currentTimeMillis())
                val existing = database.rawQuery(
                    "SELECT 1 FROM pending_sources WHERE source_event_id = ? AND payload_fingerprint = ?",
                    arrayOf(source.sourceEventId, payloadFingerprint),
                ).use { it.moveToFirst() }
                if (existing) {
                    inserted = true
                } else if (count(database) >= MAX_ENTRIES) {
                    incrementOverflow()
                } else {
                    val values = ContentValues().apply {
                        put("queue_key", payloadFingerprint)
                        put("source_event_id", source.sourceEventId)
                        put("payload_fingerprint", payloadFingerprint)
                        put("payload_ciphertext", encoded)
                        put("queued_at", System.currentTimeMillis())
                        put("next_attempt_at", System.currentTimeMillis())
                        put("retry_count", 0)
                    }
                    inserted = database.insertOrThrow("pending_sources", null, values) != -1L
                }
                database.setTransactionSuccessful()
            } finally {
                database.endTransaction()
            }
        }
        return inserted
    }

    /** Returns only due entries and expires them transactionally. */
    fun pending(nowEpochMs: Long = System.currentTimeMillis()): List<SourceCandidate> {
        val database = readableDatabase
        synchronized(DB_LOCK) {
            purgeExpired(database, nowEpochMs)
            return database.rawQuery(
                "SELECT payload_ciphertext FROM pending_sources WHERE next_attempt_at <= ? ORDER BY queued_at ASC LIMIT ?",
                arrayOf(nowEpochMs.toString(), MAX_ENTRIES.toString()),
            ).use { cursor ->
                buildList {
                    while (cursor.moveToNext()) {
                        secureStore.decrypt(cursor.getString(0))?.let(SourceCandidateCodec::decode)?.let(::add)
                    }
                }
            }
        }
    }

    fun find(sourceEventId: String): SourceCandidate? {
        val database = readableDatabase
        synchronized(DB_LOCK) {
            purgeExpired(database, System.currentTimeMillis())
            return database.rawQuery(
                "SELECT payload_ciphertext FROM pending_sources WHERE source_event_id = ? ORDER BY queued_at ASC LIMIT 1",
                arrayOf(sourceEventId),
            ).use { cursor ->
                if (!cursor.moveToFirst()) null
                else secureStore.decrypt(cursor.getString(0))?.let(SourceCandidateCodec::decode)
            }
        }
    }

    /** Exponential retry capped at one minute; no source text is persisted in error state. */
    fun recordFailure(source: SourceCandidate): Boolean = recordFailureByQueueKey(payloadFingerprint(source))

    /** Compatibility path for callers that only have the logical event ID. */
    fun recordFailure(sourceEventId: String): Boolean {
        val database = writableDatabase
        synchronized(DB_LOCK) {
            val queueKey = database.rawQuery(
                "SELECT queue_key FROM pending_sources WHERE source_event_id = ? ORDER BY queued_at ASC LIMIT 1",
                arrayOf(sourceEventId),
            ).use { if (it.moveToFirst()) it.getString(0) else null } ?: return false
            return recordFailureByQueueKeyLocked(database, queueKey)
        }
    }

    fun remove(source: SourceCandidate) {
        synchronized(DB_LOCK) {
            writableDatabase.delete(
                "pending_sources",
                "queue_key = ?",
                arrayOf(payloadFingerprint(source)),
            )
        }
    }

    /** Compatibility path that removes only the oldest variant for an ID. */
    fun remove(sourceEventId: String) {
        synchronized(DB_LOCK) {
            val database = writableDatabase
            val queueKey = database.rawQuery(
                "SELECT queue_key FROM pending_sources WHERE source_event_id = ? ORDER BY queued_at ASC LIMIT 1",
                arrayOf(sourceEventId),
            ).use { if (it.moveToFirst()) it.getString(0) else null }
            if (queueKey != null) database.delete("pending_sources", "queue_key = ?", arrayOf(queueKey))
        }
    }

    fun size(): Int = synchronized(DB_LOCK) { count(readableDatabase) }

    fun overflowCount(): Long = secureStore.get(OVERFLOW_KEY)?.toLongOrNull()?.coerceAtLeast(0L) ?: 0L

    fun clear() {
        synchronized(DB_LOCK) {
            writableDatabase.delete("pending_sources", null, null)
            secureStore.delete(LEGACY_STORAGE_KEY)
            secureStore.delete(OVERFLOW_KEY)
        }
    }

    private fun count(database: SQLiteDatabase): Int = database.rawQuery(
        "SELECT COUNT(*) FROM pending_sources",
        null,
    ).use { if (it.moveToFirst()) it.getInt(0) else 0 }

    private fun purgeExpired(database: SQLiteDatabase, nowEpochMs: Long) {
        database.delete(
            "pending_sources",
            "queued_at < ?",
            arrayOf((nowEpochMs - PENDING_TTL_MS).toString()),
        )
    }

    private fun incrementOverflow() {
        secureStore.put(OVERFLOW_KEY, (overflowCount() + 1L).toString())
    }

    /** One-time migration from the previous encrypted JSON preference queue. */
    private fun migrateLegacyJsonQueue() {
        val legacy = secureStore.get(LEGACY_STORAGE_KEY) ?: return
        val values = runCatching { org.json.JSONArray(legacy) }.getOrNull() ?: run {
            secureStore.delete(LEGACY_STORAGE_KEY)
            return
        }
        synchronized(DB_LOCK) {
            val database = writableDatabase
            database.beginTransaction()
            try {
                for (index in 0 until values.length()) {
                    val item = values.optJSONObject(index) ?: continue
                    val source = SourceCandidateCodec.decode(item.toString()) ?: continue
                    if (count(database) >= MAX_ENTRIES) {
                        incrementOverflow()
                        break
                    }
                    val payload = secureStore.encrypt(SourceCandidateCodec.encode(source))
                    database.insertWithOnConflict(
                        "pending_sources",
                        null,
                        ContentValues().apply {
                            put("queue_key", payloadFingerprint(source))
                            put("source_event_id", source.sourceEventId)
                            put("payload_fingerprint", payloadFingerprint(source))
                            put("payload_ciphertext", payload)
                            put("queued_at", item.optLong("queued_at", System.currentTimeMillis()))
                            put("next_attempt_at", System.currentTimeMillis())
                            put("retry_count", 0)
                        },
                        SQLiteDatabase.CONFLICT_IGNORE,
                    )
                }
                database.setTransactionSuccessful()
            } finally {
                database.endTransaction()
            }
        }
        secureStore.delete(LEGACY_STORAGE_KEY)
    }

    companion object {
        private const val DATABASE_NAME = "riftweld_authenticator_pending_v2.db"
        private const val DATABASE_VERSION = 2
        private const val LEGACY_STORAGE_KEY = "pending_source_queue_v2"
        private const val OVERFLOW_KEY = "pending_source_queue_overflow"
        private const val MAX_ENTRIES = 512
        private const val MAX_EVENT_ID_CHARS = 256
        private const val MAX_BODY_CHARS = 256 * 1024
        private const val MAX_RETRIES = 8
        private const val PENDING_TTL_MS = 20 * 60 * 1_000L
        private val DB_LOCK = Any()
    }

    private fun payloadFingerprint(source: SourceCandidate): String = secureStore.fingerprint(
        SourceCandidateCodec.stableFingerprintMaterial(source),
    )

    private fun createIndexes(database: SQLiteDatabase) {
        database.execSQL("CREATE INDEX IF NOT EXISTS pending_sources_due ON pending_sources(next_attempt_at, queued_at)")
        database.execSQL("CREATE INDEX IF NOT EXISTS pending_sources_lookup ON pending_sources(source_event_id, queued_at)")
    }

    private fun recordFailureByQueueKey(queueKey: String): Boolean {
        val database = writableDatabase
        synchronized(DB_LOCK) {
            return recordFailureByQueueKeyLocked(database, queueKey)
        }
    }

    private fun recordFailureByQueueKeyLocked(database: SQLiteDatabase, queueKey: String): Boolean {
        database.beginTransaction()
        return try {
            val retryCount = database.rawQuery(
                "SELECT retry_count FROM pending_sources WHERE queue_key = ?",
                arrayOf(queueKey),
            ).use { if (it.moveToFirst()) it.getInt(0) else return false }
            val nextRetryCount = (retryCount + 1).coerceAtMost(MAX_RETRIES)
            val delaySeconds = (1L shl nextRetryCount.coerceAtMost(6)).coerceAtMost(60L)
            val values = ContentValues().apply {
                put("retry_count", nextRetryCount)
                put("next_attempt_at", System.currentTimeMillis() + delaySeconds * 1_000L)
            }
            val updated = database.update(
                "pending_sources",
                values,
                "queue_key = ?",
                arrayOf(queueKey),
            ) == 1
            database.setTransactionSuccessful()
            updated
        } finally {
            database.endTransaction()
        }
    }
}
