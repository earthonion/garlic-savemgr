package com.garlicsaves.savemgr

import java.io.File
import java.io.IOException
import java.util.zip.ZipFile

internal data class Slot(val directory: String, val files: List<String>, val image: String? = null) {
    val label get() = image?.substringAfterLast('/') ?: directory.ifBlank { "Save folder" }
}

internal fun inspectArchive(archive: File): List<Slot> = ZipFile(archive).use { zip ->
    val names = mutableListOf<String>()
    var size = 0L
    for (entry in zip.entries()) {
        if (entry.isDirectory) continue
        val path = entry.name
        require(path.length in 1..512 && '\\' !in path && path.split('/').none { it == "." || it == ".." || it.isEmpty() }) {
            "Invalid path in the archive."
        }
        require(entry.size in 0..536870912L && names.size < 4096) { "Archive is too large." }
        size += entry.size
        require(size <= 536870912L) { "Expanded archive exceeds 512 MB." }
        names += path
    }
    require(names.distinctBy { it.lowercase() }.size == names.size) { "Duplicate archive entries." }
    val roots = names.filter { it == "sce_sys/param.sfo" || it.endsWith("/sce_sys/param.sfo") }
        .map { it.removeSuffix("sce_sys/param.sfo").removeSuffix("/") }
    val slots = if (roots.isNotEmpty()) {
        roots.map { root ->
            val files = names.filter { root.isEmpty() || it.startsWith("$root/") }
            Slot(root, files)
        }
    } else {
        names.filter { it.substringAfterLast('/').startsWith("sdimg_") && !it.endsWith(".bin") }.map { image ->
            val name = image.substringAfterLast('/')
            val path = image.removeSuffix(name)
            val key = path + name.removePrefix("sdimg_") + ".bin"
            Slot(path.removeSuffix("/"), listOf(image, key).filter { it in names }, image)
        }
    }
    require(slots.isNotEmpty() && slots.flatMap { it.files }.sorted() == names.sorted()) {
        "Choose a ZIP containing complete save slots only."
    }
    slots
}

internal fun SaveMgr.stageArchive(archive: File, slot: Slot, profile: Profile, titleId: String?): org.json.JSONObject {
    require(!status()) { "Close the mounted save before importing." }
    return ZipFile(archive).use { zip ->
        fun document(path: String): Document {
            val entry = zip.getEntry(path) ?: throw IOException("Missing save file.")
            return Document(path.substringAfterLast('/'), entry.size) { zip.getInputStream(entry) }
        }
        val result = if (slot.image != null) {
            prepare(Tool.Import, slot.files.map(::document), profile, "")
        } else {
            val prefix = if (slot.directory.isEmpty()) "" else slot.directory + "/"
            val metadata = slot.files.firstOrNull { it.removePrefix(prefix).equals("chives.json", true) }
            val reserved = setOf("chives.json", "ps5image", "ps5param", "ps5param_size", "ps5key")
            val files = slot.files.filterNot { it.removePrefix(prefix).lowercase() in reserved }
            val total = files.sumOf { zip.getEntry(it).size }
            val ps4 = titleId?.startsWith("CUSA") == true || slot.directory.split('/').any { it.startsWith("CUSA") }
            json("/api/create_pfs?size=$total" + if (ps4) "&ps4=1" else "", upload = metadata?.let(::document))
            for (path in files) {
                json("/api/upload_file?name=${query(path.removePrefix(prefix))}", upload = document(path))
            }
            json("/api/import_check?uid=${query(profile.id)}")
        }
        require(!result.optBoolean("sfo_zeroed") && result.optString("title_id").matches(Regex("(CUSA|PPSA)\\d{5}")) &&
            result.optString("dir_name").matches(Regex("[a-zA-Z0-9_.-]{1,64}")) &&
            result.optString("dir_name") !in setOf(".", "..")) { "The console could not verify this slot." }
        require(titleId.isNullOrBlank() || titleId == result.optString("title_id")) { "The save belongs to a different game." }
        result
    }
}
