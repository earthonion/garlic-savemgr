package com.garlicsaves.savemgr

import kotlinx.coroutines.delay
import org.json.JSONArray
import org.json.JSONObject
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.ConnectException
import java.net.HttpURLConnection
import java.net.SocketTimeoutException
import java.net.URL
import java.net.URLEncoder

data class Profile(val id: String, val name: String)
data class Save(val index: Int, val title: String, val titleId: String, val name: String,
                val user: String, val platform: String, val usb: Boolean, val backup: Boolean) {
    val source get() = if (usb) "USB" else if (backup) "Backup" else "Console"
    val fileName get() = "${titleId}_$name"
}
data class Entry(val name: String, val size: Long)
data class Library(val profiles: List<Profile>, val saves: List<Save>)

internal data class GameGroup(val key: String, val saves: List<Save>) {
    val game get() = saves.first()
}

internal fun Library.games(profileId: String, platform: String, source: String, search: String): List<GameGroup> {
    val query = search.trim()
    return saves.filter { save ->
        save.user == profileId && (platform == "All" || save.platform == platform) &&
            (source == "All" || save.source == source) &&
            (save.title.contains(query, ignoreCase = true) ||
                save.titleId.contains(query, ignoreCase = true) ||
                save.name.contains(query, ignoreCase = true))
    }.groupBy { save ->
        // A missing title ID must never merge unrelated saves.
        if (save.titleId.isBlank()) "slot:${save.index}" else "${save.platform}:${save.titleId}"
    }.map { (key, slots) -> GameGroup(key, slots) }
        .sortedWith(compareBy({ it.game.title.lowercase() }, { it.key }))
}

data class Document(val name: String, val size: Long, val read: () -> InputStream)
data class OnlineSave(val id: String, val title: String, val titleId: String, val detail: String, val score: Int)
data class OnlineList(val connected: Boolean, val entries: List<OnlineSave>, val more: Boolean, val info: String)
enum class Tool(val label: String) { Import("Import"), Decrypt("Decrypt"), Encrypt("Encrypt"), Resign("Resign") }

internal fun query(value: String) = URLEncoder.encode(value, "UTF-8").replace("+", "%20")
internal fun JSONArray.objects() = (0 until length()).map { getJSONObject(it) }
internal fun JSONObject.check(): JSONObject {
    val message = optString("error")
    if (message.isNotBlank()) throw IOException(message.take(200))
    if (has("ok") && !optBoolean("ok")) throw IOException("SaveMgr could not complete the request.")
    return this
}

internal fun library(users: JSONObject, saves: JSONObject): Library {
    val profiles = users.getJSONArray("users").objects().map {
        Profile(it.getString("id"), it.optString("name").ifBlank { "PS5 profile" })
    }
    require(profiles.isNotEmpty()) { "No profiles found on this PS5." }
    val list = saves.getJSONArray("saves").objects().mapIndexed { index, s ->
        val id = s.getString("title_id")
        Save(index, s.optString("title_name").ifBlank { id }, id, s.getString("save_name"),
            s.getString("uid"), s.getString("type").uppercase(), s.optBoolean("usb"), s.optBoolean("backup"))
    }
    return Library(profiles, list)
}

internal suspend fun waitForProfiles(
    read: suspend () -> JSONObject,
    waiting: () -> Unit,
    pause: suspend () -> Unit = { delay(2000) }
): JSONObject {
    repeat(23) { attempt ->
        try {
            return read()
        } catch (e: IOException) {
            if (e !is ConnectException && e !is SocketTimeoutException) throw e
            if (attempt == 22) throw IOException("SaveMgr did not respond. Check the console and try again.", e)
            waiting()
            pause()
        }
    }
    error("Unexpected retry state")
}

internal class SaveMgr(host: String, private val progress: (Long, Long) -> Unit = { _, _ -> }) {
    init { require(privateAddress(host)) { "Use a private IPv4 address from your PS5 settings." } }
    private val origin = "http://$host:8082"
    private var transfer: String? = null

    private fun <T> request(path: String, post: Boolean = false, upload: Document? = null,
                            read: (HttpURLConnection, InputStream) -> T): T {
        require(path.startsWith("/api/"))
        val c = URL(origin + path).openConnection() as HttpURLConnection
        c.instanceFollowRedirects = false
        c.useCaches = false
        c.connectTimeout = if (path == "/api/users") 2000 else 5000
        c.readTimeout = if (path == "/api/users") 3000 else 90000
        c.setRequestProperty("Connection", "close")
        transfer?.let { c.setRequestProperty("X-Garlic-Transfer", it) }
        if (path.startsWith("/api/cloud/")) {
            c.setRequestProperty("Origin", origin)
            c.setRequestProperty("X-Garlic-Local", "1")
        }
        try {
            if (post || upload != null) {
                c.requestMethod = "POST"
                c.doOutput = true
                c.setFixedLengthStreamingMode(upload?.size ?: 0L)
                c.setRequestProperty("Content-Type", "application/octet-stream")
                c.outputStream.use { output ->
                    upload?.read?.invoke()?.use { copy(it, output, upload.size) }
                }
            }
            val code = c.responseCode
            if (code != 200) {
                val message = c.errorStream?.use { runCatching { jsonBody(it).optString("error") }.getOrNull() }
                throw IOException(message?.takeIf { it.isNotBlank() } ?: "SaveMgr returned HTTP $code.")
            }
            return c.inputStream.use { read(c, it) }
        } finally { c.disconnect() }
    }

    private fun jsonBody(input: InputStream): JSONObject {
        val bytes = java.io.ByteArrayOutputStream()
        val buf = ByteArray(16384)
        while (true) {
            val n = input.read(buf)
            if (n < 0) break
            if (bytes.size() + n > 16 * 1024 * 1024) throw IOException("Response too large.")
            bytes.write(buf, 0, n)
        }
        return JSONObject(bytes.toString("UTF-8"))
    }

    fun json(path: String, post: Boolean = false, upload: Document? = null): JSONObject =
        request(path, post, upload) { _, input -> jsonBody(input).check() }

    fun profiles() = json("/api/users")
    fun load(users: JSONObject = profiles()) = library(users, json("/api/saves"))
    fun status() = json("/api/status").optBoolean("mounted")
    fun unmount() { json("/api/unmount") }

    fun mount(save: Save): List<Entry> {
        require(!status()) { "A save is already mounted. Finish it before opening another save." }
        require(load().saves.getOrNull(save.index) == save) { "The library changed. Refresh and select the save again." }
        val data = json("/api/mount?idx=${save.index}")
        if (data.optString("title_id") != save.titleId || data.optString("save_name") != save.name) {
            unmount()
            throw IOException("The library changed. Refresh and select the save again.")
        }
        return entries(data)
    }

    fun files() = entries(json("/api/files"))
    private fun entries(data: JSONObject) = data.getJSONArray("files").objects()
        .filterNot { it.optBoolean("dir") }.map { Entry(it.getString("name"), it.optLong("size")) }

    private fun copy(input: InputStream, output: OutputStream, expected: Long) {
        val buffer = ByteArray(65536)
        var total = 0L
        progress(0, expected)
        while (true) {
            val n = input.read(buffer)
            if (n < 0) break
            output.write(buffer, 0, n)
            total += n
            progress(total, expected)
        }
        if (total == 0L || expected >= 0 && expected != total) throw IOException("Incomplete transfer.")
    }

    fun download(path: String, target: OutputStream, post: Boolean = false) {
        request(path, post) { c, input ->
            val type = c.contentType.orEmpty()
            if (type.startsWith("application/json")) {
                jsonBody(input).check()
                throw IOException("SaveMgr returned a status instead of a file.")
            }
            if (type.startsWith("text/") || type.isBlank()) throw IOException("Unexpected file response.")
            copy(input, target, c.contentLengthLong)
        }
    }

    fun <T> transfer(action: () -> T): T {
        val id = json("/api/transfer_begin", true).getString("id")
        require(id.matches(Regex("[0-9A-Fa-f]{16}"))) { "Invalid transfer ID." }
        transfer = id
        try {
            val result = action()
            json("/api/transfer_end", true)
            return result
        } catch (e: Exception) {
            runCatching { json("/api/transfer_cancel", true) }
            throw e
        } finally { transfer = null }
    }

    fun cloud(action: String, profile: Profile, id: String = "") =
        "/api/cloud/garlicsaves/$action?uid=${query(profile.id)}&id=${query(id)}"

    fun online(profile: Profile, catalog: Boolean, search: String, page: Int): OnlineList {
        val args = JSONObject().put("q", search).put("platform", "").put("page", page)
        val data = json(if (catalog) cloud("dbcatalog", profile, args.toString()) else cloud("list", profile), true)
        if (!data.optBoolean("connected", true)) return OnlineList(false, emptyList(), false, "")
        val rows = data.getJSONArray(if (catalog) "entries" else "backups").objects().filter {
            if (catalog) it.optString("title_id").matches(Regex("(CUSA|PPSA)\\d{5}"))
            else it.optString("state") == "ready"
        }.map {
            val titleId = it.optString("title_id")
            OnlineSave(it.getString("id"), if (catalog) it.optString("title").ifBlank { titleId } else it.getString("name"),
                titleId, if (catalog) it.optString("description") else sizeText(it.optLong("size_bytes")), it.optInt("score"))
        }
        val info = if (catalog) "Community saves" else "${sizeText(data.optLong("used"))} of ${sizeText(data.optLong("quota"))} used"
        return OnlineList(true, rows, data.optBoolean("has_next"), info)
    }

    fun backup(save: Save) {
        require(load().saves.getOrNull(save.index) == save) { "The library changed. Refresh and select the save again." }
        json("/api/cloud/upload?idx=${save.index}&mode=enc", true)
        repeat(300) {
            val state = json("/api/cloud/status")
            if (!state.optBoolean("running")) {
                if (state.optBoolean("last_ok")) return
                throw IOException(state.optString("last_error").ifBlank { "Backup failed. Check the PS5 backup settings." })
            }
            Thread.sleep(2000)
        }
        throw IOException("The backup is still running. Check the console.")
    }

    fun prepare(tool: Tool, docs: List<Document>, profile: Profile, account: String): JSONObject {
        require(!status()) { "Finish the mounted save first." }
        val key = docs.singleOrNull { it.name.endsWith(".bin", true) }
        val image = docs.singleOrNull { !it.name.endsWith(".bin", true) }
            ?: throw IOException("Choose one save image and its .bin companion for PS4.")
        require(docs.size == if (key == null) 1 else 2) { "Select just one save and its optional .bin file." }
        require(key == null || key.name.equals(image.name.removePrefix("sdimg_") + ".bin", true)) { "Choose the matching PS4 .bin file." }
        if (tool == Tool.Encrypt) require(image.name.endsWith(".zip", true) && key == null) { "Choose a decrypted ZIP." }
        if (tool == Tool.Resign || tool == Tool.Encrypt && account.isNotBlank()) {
            require(account.matches(Regex("[0-9a-fA-F]{16}"))) { "Enter a 16-digit hexadecimal account ID." }
        }
        val suffix = if (key != null) "&ps4=1" else ""
        if (key != null) json("/api/upload_key", upload = key)
        val path = when (tool) {
            Tool.Import -> "/api/import_encrypted?uid=${query(profile.id)}$suffix"
            Tool.Decrypt -> "/api/decrypt_upload?name=${query(image.name)}$suffix"
            Tool.Encrypt -> "/api/encrypt_upload" + if (account.isBlank()) "" else "?aid=${query(account)}"
            Tool.Resign -> "/api/resign?aid=${query(account)}$suffix"
        }
        return json(path, upload = image)
    }
}

internal fun sizeText(bytes: Long): String = when {
    bytes >= 1073741824 -> "%.1f GB".format(bytes / 1073741824.0)
    bytes >= 1048576 -> "%.1f MB".format(bytes / 1048576.0)
    bytes >= 1024 -> "%.1f KB".format(bytes / 1024.0)
    else -> "$bytes B"
}
