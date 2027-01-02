package dev.detour.core

import android.util.Log
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.nio.charset.StandardCharsets
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.StandardCopyOption

/**
 * Last known address-health snapshot for the next VPN engine.
 *
 * The payload is routing metadata only: domain names, socket addresses, resolver
 * labels and measured counters. It never contains proxy credentials or packet
 * contents. The wall clock is stored beside the kernel's monotonic snapshot so
 * a restart can account for how long the app was actually down.
 *
 * A corrupt or unreadable file is ignored, never allowed to prevent startup.
 * Saves use a synced temporary file followed by an atomic same-directory rename,
 * so a process kill leaves either the previous complete snapshot or the new one.
 */
internal object HealingStore {
    private const val TAG = "DetourHealing"
    private const val DIR_NAME = "healing"
    private const val FILE_NAME = "pool-v1.json"
    private const val ENVELOPE_VERSION = 1
    private const val MAX_STATE_BYTES = 2 * 1024 * 1024
    // JSON string escaping of the opaque Rust state can enlarge it modestly.
    private const val MAX_FILE_BYTES = 3 * 1024 * 1024

    data class Saved(val state: String, val elapsedMs: Long)

    @Synchronized
    fun save(filesDir: File, state: String, nowWallMs: Long = System.currentTimeMillis()): Boolean {
        if (state.isEmpty() || state.toByteArray(StandardCharsets.UTF_8).size > MAX_STATE_BYTES) {
            Log.w(TAG, "Healing snapshot is empty or exceeds its byte budget; keeping the previous file")
            return false
        }
        val dir = File(filesDir, DIR_NAME)
        val target = File(dir, FILE_NAME)
        val temp = File(dir, "$FILE_NAME.tmp")
        return try {
            if (!dir.isDirectory && !dir.mkdirs()) return false
            val envelope = JSONObject()
                .put("version", ENVELOPE_VERSION)
                .put("saved_at_wall_ms", nowWallMs)
                .put("state", state)
                .toString()
                .toByteArray(StandardCharsets.UTF_8)
            if (envelope.size > MAX_FILE_BYTES) {
                Log.w(TAG, "Healing snapshot envelope exceeds its byte budget")
                return false
            }
            FileOutputStream(temp).use { output ->
                output.write(envelope)
                output.flush()
                output.fd.sync()
            }
            Files.move(
                temp.toPath(),
                target.toPath(),
                StandardCopyOption.ATOMIC_MOVE,
                StandardCopyOption.REPLACE_EXISTING,
            )
            true
        } catch (e: AtomicMoveNotSupportedException) {
            Log.w(TAG, "Atomic healing snapshot replacement is unavailable; keeping the previous file")
            false
        } catch (e: Exception) {
            Log.w(TAG, "Could not save the healing snapshot; the next start will learn again")
            false
        } finally {
            // Only removes an incomplete candidate; the target is never truncated.
            runCatching { if (temp.exists()) temp.delete() }
        }
    }

    @Synchronized
    fun load(filesDir: File, nowWallMs: Long = System.currentTimeMillis()): Saved? {
        val target = File(File(filesDir, DIR_NAME), FILE_NAME)
        return try {
            if (!target.isFile || target.length() !in 1L..MAX_FILE_BYTES.toLong()) {
                if (target.exists()) Log.w(TAG, "Ignoring an oversized or unreadable healing snapshot")
                return null
            }
            val envelope = JSONObject(String(Files.readAllBytes(target.toPath()), StandardCharsets.UTF_8))
            if (envelope.optInt("version") != ENVELOPE_VERSION) {
                Log.w(TAG, "Ignoring an unknown healing snapshot version")
                return null
            }
            val savedAt = envelope.optLong("saved_at_wall_ms", 0L)
            val state = envelope.optString("state", "")
            if (savedAt <= 0L || state.isEmpty()) {
                Log.w(TAG, "Ignoring an incomplete healing snapshot")
                return null
            }
            // A wall clock moved backwards must not make TTLs or cooldowns younger.
            Saved(state, (nowWallMs - savedAt).coerceAtLeast(0L))
        } catch (e: Exception) {
            Log.w(TAG, "Ignoring an unreadable healing snapshot; starting with an empty pool")
            null
        }
    }
}
