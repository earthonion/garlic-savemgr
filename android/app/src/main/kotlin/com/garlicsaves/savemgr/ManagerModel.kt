package com.garlicsaves.savemgr

import android.app.Application
import android.net.Uri
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.IOException
import java.io.File

enum class Tab { Library, Tools, Online, Settings }
data class Transfer(val name: String, val path: String, val post: Boolean = false)
data class Confirmation(val title: String, val message: String, val action: () -> Unit)
data class Progress(val count: Long, val size: Long)

class ManagerModel(app: Application) : AndroidViewModel(app) {
    private val prefs = app.getSharedPreferences("console", 0)
    private val resolver = app.contentResolver
    private lateinit var api: SaveMgr
    private var updateAt = 0L
    var progress by mutableStateOf<Progress?>(null)
    var consoles by mutableStateOf(emptyList<Console>())
    var searching by mutableStateOf(false)
    var busy by mutableStateOf("")
    private var connection: Job? = null
    var waitingForManager by mutableStateOf(false)
        private set
    var error by mutableStateOf<String?>(null)
    var notice by mutableStateOf<String?>(null)
    var confirmation by mutableStateOf<Confirmation?>(null)
    var console by mutableStateOf<Console?>(null)
    var profile by mutableStateOf<Profile?>(null)
    var library by mutableStateOf(Library(emptyList(), emptyList()))
    var tab by mutableStateOf(Tab.Library)
    var search by mutableStateOf("")
    var platform by mutableStateOf("All")
    var source by mutableStateOf("All")
    var selected by mutableStateOf<Save?>(null)
    var mounted by mutableStateOf(false)
    var files by mutableStateOf(emptyList<Entry>())
    var tool by mutableStateOf<Tool?>(null)
    var account by mutableStateOf("")
    var online by mutableStateOf<OnlineList?>(null)
    var catalog by mutableStateOf(true)
    var onlineQuery by mutableStateOf("")
    var page by mutableStateOf(1)
    var code by mutableStateOf<String?>(null)
    var pending by mutableStateOf<Transfer?>(null)
    var usb by mutableStateOf<List<Int>?>(null)
    var lastHost by mutableStateOf(prefs.getString("host", "").orEmpty())

    private var archive: File? = null
    private var archiveTitle: String? = null
    internal var slots by mutableStateOf<List<Slot>?>(null)
    var importing by mutableStateOf(false)

    init { discover() }

    fun discardArchive() {
        slots = null
        archive?.delete()
        archive = null
        archiveTitle = null
    }

    override fun onCleared() {
        discardArchive()
        super.onCleared()
    }

    fun previewArchive(row: OnlineSave? = null, file: Uri? = null) = work("Checking ZIP") {
        discardArchive()
        val temp = File.createTempFile("savemgr-", ".zip", getApplication<Application>().cacheDir)
        try {
            slots = io {
                temp.outputStream().use { output ->
                    if (row != null) {
                        val request = onlineRequest(row)
                        api.download(request.path, output, true)
                    } else {
                        val doc = document(file!!)
                        require(doc.size <= 536870912L) { "Choose a ZIP up to 512 MB." }
                        doc.read().use { it.copyTo(output) }
                    }
                }
                require(temp.length() <= 536870912L) { "Choose a ZIP up to 512 MB." }
                inspectArchive(temp)
            }
            archive = temp
            archiveTitle = row?.titleId
        } catch (e: Exception) {
            temp.delete()
            throw e
        }
    }

    internal fun selectSlot(slot: Slot) = work("Preparing ${slot.label}") {
        val user = profile!!
        val result = io {
            require(!api.status()) { "Close the mounted save first." }
            try {
                api.stageArchive(archive!!, slot, user, archiveTitle)
            } catch (e: Exception) {
                runCatching { api.unmount() }
                throw e
            }
        }
        discardArchive()
        importPreview(result, user)
    }

    fun discover() {
        if (searching) return
        searching = true
        viewModelScope.launch {
            try {
                consoles = withContext(Dispatchers.IO) { Discovery.discover() }
            } catch (_: IOException) {
                error = "Discovery is unavailable. Check Wi-Fi or enter the PS5 address."
            } finally { searching = false }
        }
    }

    private fun work(label: String, connecting: Boolean = false, operation: suspend () -> Unit) {
        if (busy.isNotEmpty()) return
        busy = label
        progress = null
        val job = viewModelScope.launch {
            try {
                operation()
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                error = e.message?.take(220) ?: "Check the PS5 connection and try again."
            } finally {
                busy = ""
                progress = null
            }
        }
        if (connecting) connection = job
    }

    private suspend fun <T> io(block: () -> T) = withContext(Dispatchers.IO) { block() }

    fun cancelConnection() {
        connection?.cancel()
    }

    fun connect(target: Console) {
        work("Connecting to ${target.label}", connecting = true) {
            val client = SaveMgr(target.host) { count, size ->
                val now = System.nanoTime()
                if (now - updateAt > 100000000L || count == size) {
                    progress = Progress(count, size)
                    updateAt = now
                }
            }
            val users = try {
                withTimeout(45000L) {
                    waitForProfiles(read = { io { client.profiles() } }, waiting = {
                        waitingForManager = true
                        busy = "Waiting for SaveMgr"
                    })
                }
            } catch (_: TimeoutCancellationException) {
                throw IOException("SaveMgr did not respond. Check the console and try again.")
            } finally {
                waitingForManager = false
            }
            busy = "Loading your saves"
            val loaded = io { client.load(users) }
            api = client
            library = loaded
            profile = loaded.profiles.firstOrNull { it.id == prefs.getString("profile", "") } ?: loaded.profiles.first()
            console = target
            lastHost = target.host
            prefs.edit().putString("host", target.host).apply()
            tab = Tab.Library
            search = ""
            selected = null
            online = null
        }
    }

    fun disconnect() {
        discardArchive()
        console = null
        selected = null
        profile = null
        online = null
        code = null
        tool = null
        account = ""
        discover()
    }

    fun selectProfile(value: Profile) {
        profile = value
        prefs.edit().putString("profile", value.id).apply()
        selected = null
        online = null
        code = null
        account = ""
        tool = null
        page = 1
        if (tab == Tab.Online) loadOnline()
    }

    fun refresh() = work("Refreshing saves") {
        library = io { api.load() }
        profile = library.profiles.firstOrNull { it.id == profile?.id } ?: library.profiles.first()
        selected = null
    }

    fun showTab(value: Tab) {
        tab = value
        selected = null
        tool = null
        if (value == Tab.Online && online == null) loadOnline()
    }

    fun open(save: Save) {
        if (mounted) return
        selected = save
        files = emptyList()
    }

    fun mount() = work("Opening save") {
        files = io { api.mount(selected!!) }
        mounted = true
    }

    fun finishMount() = work("Closing save") {
        io { api.unmount() }
        mounted = false
        files = emptyList()
        selected = null
        notice = "Save closed."
    }

    fun download(file: Transfer, uri: Uri?) {
        pending = null
        if (uri == null) return
        work("Saving ${file.name}") {
            io {
                try {
                    resolver.openOutputStream(uri, "w")!!.use { api.download(file.path, it, file.post) }
                } catch (e: Exception) {
                    runCatching { DocumentsContract.deleteDocument(resolver, uri) }
                    throw e
                }
            }
            notice = "Saved ${file.name}"
        }
    }

    fun backup() = work("Backing up save") {
        io { api.backup(selected!!) }
        notice = "Backup finished."
    }

    fun usbList() = work("Checking USB drives") {
        val list = io { api.json("/api/usb_list").getJSONArray("usb") }
        if (list.length() == 0) throw IOException("No USB drive found on your PS5.")
        usb = List(list.length()) { list.getInt(it) }
    }

    fun dumpUsb(drive: Int) = work("Copying to USB") {
        io { api.json("/api/dump_usb?idx=${selected!!.index}&usb=$drive") }
        notice = "Saved to USB $drive."
    }

    fun importUsb(save: Save) {
        confirmation = Confirmation("Import from USB?", "${save.title} · ${save.name} to ${profile!!.name}") {
            work("Importing from USB") {
                val result = io { api.json("/api/import_usb_save?idx=${save.index}&uid=${query(profile!!.id)}") }
                library = io { api.load() }
                selected = null
                notice = result.optString("warning").ifBlank { "USB save imported." }
            }
        }
    }

    fun delete(save: Save) {
        confirmation = Confirmation("Delete this save?", "${save.title} · ${save.name}\nThis permanently removes the selected save from ${save.source}.") {
            work("Deleting save") {
                io {
                    val latest = api.load().saves.getOrNull(save.index)
                    require(latest == save) { "The library changed. Refresh before deleting." }
                    api.json("/api/delete_save?idx=${save.index}")
                }
                selected = null
                library = io { api.load() }
                notice = "Save deleted."
            }
        }
    }

    private fun document(uri: Uri): Document {
        resolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE), null, null, null)?.use {
            if (it.moveToFirst()) {
                val size = it.getLong(1)
                require(size > 0) { "Choose a file with a known size." }
                return Document(it.getString(0), size) { resolver.openInputStream(uri) ?: throw IOException("Cannot open file.") }
            }
        }
        throw IOException("Could not read this file.")
    }

    fun deleteFile(entry: Entry) {
        confirmation = Confirmation("Delete this file?", "Remove ${entry.name} from the mounted save?") {
            work("Deleting file") {
                files = io {
                    api.json("/api/delete_file?name=${query(entry.name)}")
                    api.files()
                }
            }
        }
    }

    fun addFile(uri: Uri?, replace: String?) {
        if (uri == null) return
        work("Uploading file") {
            files = io {
                val doc = document(uri)
                val name = replace ?: doc.name
                require(name.split('/').none { it == ".." || it == "." || it.isEmpty() }) { "Invalid file name." }
                if (replace == null && api.json("/api/file_exists?name=${query(name)}").optBoolean("exists")) {
                    throw IOException("This file already exists. Select it to replace it.")
                }
                api.json("/api/upload_file?name=${query(name)}", upload = doc)
                api.files()
            }
            notice = "Uploaded to the mounted save. Close the save to finish."
        }
    }

    fun runTool(action: Tool, chosen: List<Uri>, target: Uri?) {
        if (chosen.isEmpty() || action != Tool.Import && target == null) return
        work(action.label) {
            val user = profile!!
            val docs = io { chosen.map(::document) }
            val image = docs.first { !it.name.endsWith(".bin", true) }
            if (action == Tool.Import) {
                val preview = io { api.prepare(action, docs, user, account) }
                if (preview.optBoolean("sfo_zeroed")) {
                    io { api.unmount() }
                    throw IOException("This save needs metadata recovery before import.")
                }
                importPreview(preview, user)
                return@work
            }
            io {
                try {
                    resolver.openOutputStream(target!!, "w")!!.use { output ->
                        api.transfer {
                            val result = api.prepare(action, docs, user, account)
                            val path = when (action) {
                                Tool.Decrypt -> "/api/download"
                                Tool.Encrypt -> "/api/encrypt_download?name=${query(result.optString("encrypted_name", "save"))}"
                                Tool.Resign -> "/api/resign_download?name=${query(image.name + "_resigned")}" +
                                    if (docs.size == 2) "&ps4=1" else ""
                                else -> error("Unsupported action")
                            }
                            api.download(path, output)
                            if (action == Tool.Decrypt) api.unmount()
                        }
                    }
                } catch (e: Exception) {
                    runCatching { DocumentsContract.deleteDocument(resolver, target!!) }
                    throw e
                }
            }
            notice = "${action.label} finished. File saved."
        }
    }

    private fun importPreview(preview: org.json.JSONObject, user: Profile) {
        importing = true
        val game = preview.optString("title_id")
        val slot = preview.optString("dir_name")
        val existing = preview.optBoolean("exists")
        val description = if (preview.optBoolean("sfo_zeroed")) "The save metadata could not be verified." else
            "$game · $slot\nProfile: ${user.name}" + if (existing) "\nThis will replace the existing slot." else ""
        confirmation = Confirmation(if (existing) "Replace save?" else "Install this save?", description) {
            work("Installing save") {
                val result = io { api.json("/api/import_finish?uid=${query(user.id)}") }
                require(!result.optBoolean("sfo_zeroed")) { "The console requires metadata recovery." }
                importing = false
                library = io { api.load() }
                notice = result.optString("warning").ifBlank { "Save imported." }
                showTab(Tab.Library)
            }
        }
    }

    fun cancelImport() = work("Cancelling import") {
        io { api.unmount() }
        importing = false
    }

    fun useCurrentAccount() = work("Reading active account") {
        val info = io { api.json("/api/account_current") }
        account = info.getString("account_id")
    }

    fun loadOnline() = work("Loading online saves") {
        online = io { api.online(profile!!, catalog, onlineQuery, page) }
    }

    fun link() = work("Connecting to GarlicSaves") {
        val prefix = if (catalog) "db" else ""
        val user = profile!!
        code = io { api.json(api.cloud(prefix + "connect", user), true).getString("code") }
    }

    fun checkLink() = work("Checking approval") {
        val prefix = if (catalog) "db" else ""
        val user = profile!!
        val result = io { api.json(api.cloud(prefix + "poll", user), true) }
        if (result.optBoolean("pending")) {
            notice = "Approve the code in your browser first."
        } else {
            code = null
            online = io { api.online(user, catalog, onlineQuery, page) }
        }
    }

    private fun onlineRequest(row: OnlineSave): Transfer {
        val path = if (catalog) api.cloud("dbdownload", profile!!, "${row.id}:${row.titleId}")
            else api.cloud("download", profile!!, row.id)
        return Transfer(if (catalog) "${row.titleId}_${row.id}.zip" else row.title, path, true)
    }

    fun onlineDownload(row: OnlineSave) { pending = onlineRequest(row) }

    fun unlink() = work("Disconnecting GarlicSaves") {
        io { api.json(api.cloud(if (catalog) "dbdisconnect" else "disconnect", profile!!), true) }
        online = OnlineList(false, emptyList(), false, "")
        code = null
    }
}
