package com.garlicsaves.savemgr

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class ManagerTest {
    @Test fun discoverOnlyPs5OnLocalNetwork() {
        val reply = "HTTP/1.1 200 OK\r\nhost-name:Living room\r\nhost-type:PS5\r\n"
        assertEquals(Console("192.168.0.2", "Living room"), Discovery.parse("192.168.0.2", reply))
        assertNull(Discovery.parse("192.168.0.2", reply.replace("PS5", "PS4")))
        assertNull(Discovery.parse("192.168.0.2", reply.replace("200", "620")))
        assertNull(Discovery.parse("192.167.0.107", reply))
        assertNull(Discovery.parse("10.0.0.1", "unrelated response"))
        assertFalse(privateAddress("192.168.1.2:8082"))
        assertFalse(privateAddress("192.168.0.2@host"))
        assertFalse(privateAddress("192.168.0.999"))
    }

    @Test fun libraryKeepsOriginalConsoleIndex() {
        val users = JSONObject("""{"users":[{"id":"profile1","name":"User"}]}""")
        val saves = JSONObject("""{"saves":[
            {"uid":"profile2","type":"ps5","title_id":"PPSA00001","save_name":"slot1"},
            {"uid":"profile1","type":"ps4","title_id":"CUSA00001","save_name":"slot2","usb":true},
            {"uid":"profile1","type":"ps5","title_id":"PPSA00002","save_name":"slot3","backup":true}
        ]}""")
        val result = library(users, saves)
        val filtered = result.saves.filter { it.user == result.profiles.first().id }
        assertEquals(listOf(1, 2), filtered.map { it.index })
        assertEquals(listOf("USB", "Backup"), filtered.map { it.source })
        assertEquals("CUSA00001", filtered.first().title)
    }

    @Test fun libraryGroupsMatchingSlotsWithoutLosingConsoleIndexes() {
        val first = Save(4, "Game", "PPSA00001", "sdimg_Auto", "one", "PS5", false, false)
        val library = Library(emptyList(), listOf(
            first,
            first.copy(index = 5, user = "two"),
            first.copy(index = 6, titleId = "PPSA00002"),
            first.copy(index = 7, platform = "PS4"),
            first.copy(index = 8, name = "sdimg_Manual", usb = true),
            first.copy(index = 9, backup = true)
        ))
        val groups = library.games("one", "All", "All", "")
        assertEquals(3, groups.size)
        assertEquals(listOf(4, 8, 9), groups.single { it.game == first }.saves.map { it.index })
        assertEquals(8, library.games("one", "PS5", "USB", "manual").single().game.index)
        assertEquals(9, library.games("one", "All", "Backup", "ppsa00001").single().game.index)
        assertEquals(5, library.games("two", "All", "All", "GAME").single().game.index)
        assertTrue(library.games("one", "PS4", "USB", "").isEmpty())
    }

    @Test fun missingTitleIdsDoNotMergeUnrelatedSlots() {
        val slot = Save(0, "Unknown", "", "Slot", "one", "PS5", false, false)
        val library = Library(emptyList(), listOf(slot, slot.copy(index = 1)))
        assertEquals(2, library.games("one", "All", "All", "").size)
    }

    @Test fun jsonErrorsAndCloudPaths() {
        assertThrows(java.io.IOException::class.java) { JSONObject("""{"error":"No save mounted"}""").check() }
        assertThrows(java.io.IOException::class.java) { JSONObject("""{"ok":false}""").check() }
        val api = SaveMgr("192.168.0.1")
        assertEquals("/api/cloud/garlicsaves/dbdownload?uid=abcd1234&id=12%3APPSA00001",
            api.cloud("dbdownload", Profile("abcd1234", "Test"), "12:PPSA00001"))
        assertEquals("slot%20one%2Fname%26", query("slot one/name&"))
    }
}

class ArchiveTest {
    private fun fixture(vararg names: String): java.io.File {
        val file = kotlin.io.path.createTempFile(suffix = ".zip").toFile()
        file.deleteOnExit()
        java.util.zip.ZipOutputStream(file.outputStream()).use { zip ->
            for (name in names) {
                zip.putNextEntry(java.util.zip.ZipEntry(name))
                zip.write(byteArrayOf(1, 2, 3))
                zip.closeEntry()
            }
        }
        return file
    }

    @Test fun separatedSlots() {
        val zip = fixture("first/sce_sys/param.sfo", "first/save", "second/sce_sys/param.sfo", "second/save")
        val slots = inspectArchive(zip)
        assertEquals(listOf("first", "second"), slots.map { it.label })
        assertEquals(listOf("first/sce_sys/param.sfo", "first/save"), slots.first().files)
    }

    @Test fun pairedPs4Images() {
        val zip = fixture("CUSA00001/sdimg_slot", "CUSA00001/slot.bin")
        val slot = inspectArchive(zip).single()
        assertEquals("sdimg_slot", slot.label)
        assertEquals(2, slot.files.size)
    }

    @Test fun rejectsUnsafePathsAndOrphans() {
        assertThrows(IllegalArgumentException::class.java) { inspectArchive(fixture("../save/sce_sys/param.sfo")) }
        assertThrows(IllegalArgumentException::class.java) { inspectArchive(fixture("slot/sce_sys/param.sfo", "orphan")) }
    }
}

class ConnectionTest {
    @Test fun connectsImmediatelyOrAfterStartup() = kotlinx.coroutines.runBlocking<Unit> {
        var attempts = 0
        var waits = 0
        val result = waitForProfiles(read = {
            attempts++
            if (attempts == 1) throw java.net.ConnectException()
            JSONObject("""{"users":[]}""")
        }, waiting = { waits++ }, pause = {})
        assertEquals(2, attempts)
        assertEquals(1, waits)
        assertTrue(result.has("users"))
        waitForProfiles(read = { result }, waiting = { fail() }, pause = { fail() })
    }

    @Test fun doesNotRetryBadResponsesOrCancellation() = kotlinx.coroutines.runBlocking<Unit> {
        try {
            waitForProfiles(read = { throw java.io.IOException("Unexpected response") }, waiting = { fail() })
            fail()
        } catch (e: java.io.IOException) {
            assertEquals("Unexpected response", e.message)
        }
        try {
            waitForProfiles(read = { throw java.net.ConnectException() }, waiting = {},
                pause = { throw kotlinx.coroutines.CancellationException() })
            fail()
        } catch (_: kotlinx.coroutines.CancellationException) {}
    }

    @Test fun retriesAreBounded() = kotlinx.coroutines.runBlocking<Unit> {
        var attempts = 0
        try {
            waitForProfiles(read = { attempts++; throw java.net.SocketTimeoutException() }, waiting = {}, pause = {})
            fail()
        } catch (_: java.io.IOException) {
            assertEquals(23, attempts)
        }
    }
}

class DescriptionTest {
    @Test fun formatsTextAndPreservesLineBreaks() {
        val source = "**Level 100**\n- *Coins*\n- `slot 1`\n- ~~Old save~~"
        val full = formatDescription(source, false)
        assertEquals("Level 100\n• Coins\n• slot 1\n• Old save", full.text.text)
        assertEquals(4, full.text.spanStyles.size)
        assertEquals("Level 100 • Coins • slot 1 • Old save", formatDescription(source, true).text.text)
    }

    @Test fun respectsExplicitLinksAndKeepsMediaInert() {
        val source = "[Guide](https://example.org) ![Cover](https://example.org/image.png) [Bad](javascript:alert(1))"
        val full = formatDescription(source, false)
        assertEquals(listOf("https://example.org"), full.links)
        assertEquals("Guide Cover Bad", full.text.text)
        assertEquals("<b>Text</b>", formatDescription("<b>Text</b>", false).text.text)
    }

    @Test fun keepsOrderedListsAndHeadings() {
        val full = formatDescription("# Details\n\n3. First\n4. Second", false)
        assertEquals("Details\n3. First\n4. Second", full.text.text)
    }
}
