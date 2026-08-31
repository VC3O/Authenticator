package com.riftweld.authenticator.source

import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper
import com.riftweld.authenticator.model.Channel
import com.riftweld.authenticator.model.SourceCandidate
import com.riftweld.authenticator.security.SecureStore

/**
 * Durable source-event ledger.  It stores keyed fingerprints and provider
 * identity facts only; source bodies remain in the encrypted pending queue or
 * process memory and are never written here.
 */
class LocalEventDatabase(context: Context) : SQLiteOpenHelper(
    context.applicationContext,
    DATABASE_NAME,
    null,
    DATABASE_VERSION,
) {
    private val secureStore = SecureStore(context.applicationContext)

    override fun onCreate(database: SQLiteDatabase) {
        database.execSQL(
            """
            CREATE TABLE source_events (
                event_id TEXT PRIMARY KEY,
                channel TEXT NOT NULL,
                representation TEXT NOT NULL,
                provider_message_id TEXT,
                body_fingerprint TEXT NOT NULL,
                event_fingerprint TEXT NOT NULL,
                sender_fingerprint TEXT,
                received_at INTEGER NOT NULL,
                observed_at INTEGER NOT NULL,
                uncertain INTEGER NOT NULL DEFAULT 0,
                processed INTEGER NOT NULL DEFAULT 0,
                physical_binding_id TEXT,
                canonical_event_id TEXT,
                cursor_kind TEXT,
                cursor_value TEXT,
                cursor_reliable INTEGER
            )
            """.trimIndent(),
        )
        database.execSQL(
            "CREATE INDEX source_events_lookup ON source_events(physical_binding_id, channel, body_fingerprint, received_at)",
        )
        database.execSQL(
            "CREATE INDEX source_events_provider ON source_events(channel, representation, provider_message_id)",
        )
        database.execSQL(
            "CREATE TABLE source_state (state_key TEXT PRIMARY KEY, state_value TEXT NOT NULL, updated_at INTEGER NOT NULL)",
        )
    }

    override fun onUpgrade(database: SQLiteDatabase, oldVersion: Int, newVersion: Int) {
        if (oldVersion < 4) {
            database.execSQL("ALTER TABLE source_events ADD COLUMN provider_message_id TEXT")
            database.execSQL("ALTER TABLE source_events ADD COLUMN event_fingerprint TEXT")
            database.execSQL("ALTER TABLE source_events ADD COLUMN canonical_event_id TEXT")
            database.execSQL("CREATE INDEX source_events_provider ON source_events(channel, representation, provider_message_id)")
            database.execSQL(
                "UPDATE source_events SET event_fingerprint = body_fingerprint WHERE event_fingerprint IS NULL",
            )
        }
        if (oldVersion < 5) {
            database.execSQL("DROP INDEX IF EXISTS source_events_lookup")
            database.execSQL(
                "CREATE INDEX source_events_lookup ON source_events(physical_binding_id, channel, body_fingerprint, received_at)",
            )
        }
    }

    /**
     * Records an event atomically and returns the decision that the relay must
     * make.  A duplicate is never confused with an event-ID collision.
     */
    fun record(source: SourceCandidate): DeduplicationDecision {
        val database = writableDatabase
        val receivedAt = source.receivedAt.toEpochMilli()
        val bindingScope = source.physicalBindingId?.let { "binding:$it" } ?: "binding:<none>"
        val bodyFingerprint = secureStore.fingerprint(
            "${source.channel.wireValue}|$bindingScope|${normalize(source.body)}",
        )
        val senderFingerprint = source.sender?.let {
            secureStore.fingerprint(normalize(it).lowercase())
        }
        val eventFingerprint = secureStore.fingerprint(
            listOf(
                source.channel.wireValue,
                bindingScope,
                source.representation,
                normalize(source.body),
                normalize(source.sender.orEmpty()).lowercase(),
                source.providerMessageId.orEmpty(),
                source.receivedAt.toEpochMilli().toString(),
            ).joinToString("|"),
        )
        var decision = DeduplicationDecision.ACCEPT
        synchronized(DB_LOCK) {
            database.beginTransaction()
            try {
                purgeExpired(database, System.currentTimeMillis())
                val existing = findByEventId(database, source.sourceEventId)
                if (existing != null) {
                    if (existing.eventFingerprint != null && existing.eventFingerprint != eventFingerprint) {
                        insertCollision(database, source, bodyFingerprint, senderFingerprint, eventFingerprint)
                        decision = DeduplicationDecision.UNCERTAIN
                    } else if (existing.uncertain) {
                        decision = DeduplicationDecision.UNCERTAIN
                    } else {
                        decision = if (existing.processed) {
                            DeduplicationDecision.DUPLICATE
                        } else {
                            DeduplicationDecision.PENDING
                        }
                    }
                } else {
                    val recent = recentEvents(
                        database = database,
                        channel = source.channel,
                        physicalBindingId = source.physicalBindingId,
                        bodyFingerprint = bodyFingerprint,
                        receivedAt = receivedAt,
                    )
                    decision = SourceEventDeduplicator.relationship(source, senderFingerprint, recent)
                    insertEvent(
                        database = database,
                        source = source,
                        bodyFingerprint = bodyFingerprint,
                        senderFingerprint = senderFingerprint,
                        eventFingerprint = eventFingerprint,
                        uncertain = decision == DeduplicationDecision.UNCERTAIN,
                        processed = decision == DeduplicationDecision.DUPLICATE,
                        canonicalEventId = if (decision == DeduplicationDecision.DUPLICATE) {
                            recent.firstOrNull {
                                it.representation != source.representation ||
                                    it.providerMessageId == source.providerMessageId
                            }?.eventId
                        } else null,
                    )
                }
                database.setTransactionSuccessful()
            } finally {
                database.endTransaction()
            }
        }
        return decision
    }

    @Synchronized
    fun markProcessed(eventId: String, physicalBindingId: String?) {
        val where = if (physicalBindingId == null) {
            "event_id = ? AND physical_binding_id IS NULL"
        } else {
            "event_id = ? AND physical_binding_id = ?"
        }
        val args = if (physicalBindingId == null) {
            arrayOf(eventId)
        } else {
            arrayOf(eventId, physicalBindingId)
        }
        writableDatabase.update(
            "source_events",
            ContentValues().apply { put("processed", 1) },
            where,
            args,
        )
    }

    @Synchronized
    fun clear() {
        writableDatabase.delete("source_events", null, null)
        writableDatabase.delete("source_state", null, null)
    }

    @Synchronized
    fun setState(key: String, value: String) {
        val safeKey = secureStore.fingerprint(key)
        val encrypted = secureStore.encrypt(value)
        writableDatabase.insertWithOnConflict(
            "source_state",
            null,
            ContentValues().apply {
                put("state_key", safeKey)
                put("state_value", encrypted)
                put("updated_at", System.currentTimeMillis())
            },
            SQLiteDatabase.CONFLICT_REPLACE,
        )
    }

    @Synchronized
    fun state(key: String): String? {
        val safeKey = secureStore.fingerprint(key)
        return readableDatabase.rawQuery(
            "SELECT state_value FROM source_state WHERE state_key = ?",
            arrayOf(safeKey),
        ).use { cursor ->
            if (cursor.moveToFirst()) secureStore.decrypt(cursor.getString(0)) else null
        }
    }

    @Synchronized
    fun deleteState(key: String) {
        val safeKey = secureStore.fingerprint(key)
        writableDatabase.delete("source_state", "state_key = ?", arrayOf(safeKey))
    }

    /** Atomic encrypted monotonic counter shared by all source observers. */
    fun nextCounter(key: String): Long {
        require(key.matches(Regex("[a-zA-Z0-9_.:-]{1,128}"))) { "invalid counter key" }
        val safeKey = secureStore.fingerprint(key)
        synchronized(DB_LOCK) {
            val database = writableDatabase
            database.beginTransaction()
            return try {
                val current = database.rawQuery(
                    "SELECT state_value FROM source_state WHERE state_key = ?",
                    arrayOf(safeKey),
                ).use { cursor ->
                    if (cursor.moveToFirst()) {
                        secureStore.decrypt(cursor.getString(0))?.toLongOrNull()?.coerceAtLeast(0L) ?: 0L
                    } else {
                        0L
                    }
                }
                val next = current + 1L
                database.insertWithOnConflict(
                    "source_state",
                    null,
                    ContentValues().apply {
                        put("state_key", safeKey)
                        put("state_value", secureStore.encrypt(next.toString()))
                        put("updated_at", System.currentTimeMillis())
                    },
                    SQLiteDatabase.CONFLICT_REPLACE,
                )
                database.setTransactionSuccessful()
                next
            } finally {
                database.endTransaction()
            }
        }
    }

    private fun insertEvent(
        database: SQLiteDatabase,
        source: SourceCandidate,
        bodyFingerprint: String,
        senderFingerprint: String?,
        eventFingerprint: String,
        uncertain: Boolean,
        processed: Boolean,
        canonicalEventId: String?,
    ) {
        database.insertWithOnConflict(
            "source_events",
            null,
            eventValues(
                source = source,
                bodyFingerprint = bodyFingerprint,
                senderFingerprint = senderFingerprint,
                eventFingerprint = eventFingerprint,
                uncertain = uncertain,
                processed = processed,
                eventId = source.sourceEventId,
                canonicalEventId = canonicalEventId,
            ),
            SQLiteDatabase.CONFLICT_IGNORE,
        )
    }

    private fun insertCollision(
        database: SQLiteDatabase,
        source: SourceCandidate,
        bodyFingerprint: String,
        senderFingerprint: String?,
        eventFingerprint: String,
    ) {
        val collisionId = "${source.sourceEventId}-collision-${eventFingerprint.take(20)}"
        database.insertWithOnConflict(
            "source_events",
            null,
            eventValues(
                source = source,
                bodyFingerprint = bodyFingerprint,
                senderFingerprint = senderFingerprint,
                eventFingerprint = eventFingerprint,
                uncertain = true,
                processed = false,
                eventId = collisionId.take(MAX_EVENT_ID_CHARS),
                canonicalEventId = source.sourceEventId,
            ),
            SQLiteDatabase.CONFLICT_IGNORE,
        )
    }

    private fun eventValues(
        source: SourceCandidate,
        bodyFingerprint: String,
        senderFingerprint: String?,
        eventFingerprint: String,
        uncertain: Boolean,
        processed: Boolean,
        eventId: String,
        canonicalEventId: String?,
    ): ContentValues = ContentValues().apply {
        put("event_id", eventId)
        put("channel", source.channel.wireValue)
        put("representation", source.representation)
        put("provider_message_id", source.providerMessageId)
        put("body_fingerprint", bodyFingerprint)
        put("event_fingerprint", eventFingerprint)
        put("sender_fingerprint", senderFingerprint)
        put("received_at", source.receivedAt.toEpochMilli())
        put("observed_at", source.observedAt.toEpochMilli())
        put("uncertain", if (uncertain) 1 else 0)
        put("processed", if (processed) 1 else 0)
        put("physical_binding_id", source.physicalBindingId)
        put("canonical_event_id", canonicalEventId)
        put("cursor_kind", source.sourceCursor?.kind)
        put("cursor_value", source.sourceCursor?.value)
        put("cursor_reliable", source.sourceCursor?.reliable?.let { if (it) 1 else 0 })
    }

    private fun findByEventId(database: SQLiteDatabase, eventId: String): ExistingSourceEvent? = database.rawQuery(
        "SELECT event_id, representation, provider_message_id, event_fingerprint, received_at, " +
            "uncertain, processed, sender_fingerprint, physical_binding_id " +
            "FROM source_events WHERE event_id = ?",
        arrayOf(eventId),
    ).use { cursor ->
        if (!cursor.moveToFirst()) null else ExistingSourceEvent(
            eventId = cursor.getString(0),
            representation = cursor.getString(1),
            providerMessageId = cursor.getString(2),
            eventFingerprint = cursor.getString(3),
            receivedAt = cursor.getLong(4),
            uncertain = cursor.getInt(5) != 0,
            processed = cursor.getInt(6) != 0,
            senderFingerprint = cursor.getString(7),
            physicalBindingId = cursor.getString(8),
        )
    }

    private fun recentEvents(
        database: SQLiteDatabase,
        channel: Channel,
        physicalBindingId: String?,
        bodyFingerprint: String,
        receivedAt: Long,
    ): List<ExistingSourceEvent> {
        val bindingClause = if (physicalBindingId == null) {
            "physical_binding_id IS NULL"
        } else {
            "physical_binding_id = ?"
        }
        val args = buildList {
            add(channel.wireValue)
            add(bodyFingerprint)
            if (physicalBindingId != null) add(physicalBindingId)
            add((receivedAt - DEDUP_WINDOW_MS).toString())
            add((receivedAt + DEDUP_WINDOW_MS).toString())
        }.toTypedArray()
        return database.rawQuery(
            "SELECT event_id, representation, provider_message_id, event_fingerprint, received_at, " +
                "uncertain, processed, sender_fingerprint, physical_binding_id FROM source_events " +
                "WHERE channel = ? AND body_fingerprint = ? AND $bindingClause " +
                "AND received_at BETWEEN ? AND ? ORDER BY received_at ASC",
            args,
        ).use { cursor ->
            buildList {
                while (cursor.moveToNext()) add(
                    ExistingSourceEvent(
                        eventId = cursor.getString(0),
                        representation = cursor.getString(1),
                        providerMessageId = cursor.getString(2),
                        eventFingerprint = cursor.getString(3),
                        receivedAt = cursor.getLong(4),
                        uncertain = cursor.getInt(5) != 0,
                        processed = cursor.getInt(6) != 0,
                        senderFingerprint = cursor.getString(7),
                        physicalBindingId = cursor.getString(8),
                    ),
                )
            }
        }
    }

    private fun purgeExpired(database: SQLiteDatabase, nowEpochMs: Long) {
        database.delete(
            "source_events",
            "received_at < ?",
            arrayOf((nowEpochMs - RETENTION_WINDOW_MS).toString()),
        )
    }

    private fun normalize(value: String): String = value.replace(Regex("\\s+"), " ").trim()

    companion object {
        private const val DATABASE_NAME = "riftweld_authenticator_v2.db"
        private const val DATABASE_VERSION = 5
        private const val DEDUP_WINDOW_MS = 60_000L
        private const val RETENTION_WINDOW_MS = 3_600_000L
        private const val MAX_EVENT_ID_CHARS = 256
        private val DB_LOCK = Any()
    }
}
