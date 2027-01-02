package com.garlicsaves.savemgr

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.*
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.*
import androidx.compose.material.icons.automirrored.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.viewmodel.compose.viewModel

private val Ink = Color(0xff090c15)
private val Panel = Color(0xff151a29)
private val Line = Color(0xff2a3245)
private val Mint = Color(0xff76e5c6)
private val Accent = Color(0xffada7ff)
private val Muted = Color(0xffa9b4cb)
private val TextColor = Color(0xfff3f5ff)
private val managerColors = darkColorScheme(
    primary = Accent, onPrimary = Color(0xff1b1749), surface = Panel, background = Ink,
    onSurface = TextColor, onBackground = TextColor, onSurfaceVariant = Muted, outline = Line,
    primaryContainer = Color(0xff353462), onPrimaryContainer = Color.White, secondaryContainer = Color(0xff292c50)
)
private val icons = listOf(Icons.AutoMirrored.Rounded.List, Icons.Rounded.Build, Icons.Rounded.Share, Icons.Rounded.Settings)

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            MaterialTheme(colorScheme = managerColors) { SaveApp(viewModel()) }
        }
    }
}

@Composable
private fun SaveApp(vm: ManagerModel) {
    val snackbar = remember { SnackbarHostState() }
    val libraryState = rememberLazyListState()
    val expandedGames = remember(vm.console, vm.profile, vm.platform, vm.source, vm.search) {
        mutableStateMapOf<String, Boolean>()
    }
    val save = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("*/*")) { uri ->
        vm.pending?.let { vm.download(it, uri) }
    }
    LaunchedEffect(vm.pending) { vm.pending?.let { save.launch(it.name) } }
    LaunchedEffect(vm.notice) {
        vm.notice?.let { snackbar.showSnackbar(it); vm.notice = null }
    }
    BackHandler(vm.console != null) {
        when {
            vm.busy.isNotEmpty() -> Unit
            vm.importing -> vm.cancelImport()
            vm.mounted -> vm.finishMount()
            vm.selected != null -> vm.selected = null
            vm.tool != null -> vm.tool = null
            vm.tab != Tab.Library -> vm.showTab(Tab.Library)
            else -> vm.disconnect()
        }
    }
    Scaffold(containerColor = Ink, snackbarHost = { SnackbarHost(snackbar) }, bottomBar = {
        if (vm.console != null && vm.selected == null && vm.tool == null) {
            NavigationBar(containerColor = Panel) {
                Tab.entries.forEachIndexed { index, tab ->
                    NavigationBarItem(selected = vm.tab == tab, onClick = { vm.showTab(tab) },
                        icon = { Icon(icons[index], null) }, label = { Text(tab.name) })
                }
            }
        }
    }) { pads ->
        Column(Modifier.padding(pads).fillMaxSize().imePadding().padding(horizontal = 20.dp)) {
            if (vm.console == null) DiscoveryScreen(vm)
            else {
                Header(vm)
                when {
                    vm.selected != null -> Details(vm, vm.selected!!)
                    vm.tool != null -> ToolScreen(vm, vm.tool!!)
                    vm.tab == Tab.Library -> LibraryScreen(vm, libraryState, expandedGames)
                    vm.tab == Tab.Tools -> Tools(vm)
                    vm.tab == Tab.Online -> Online(vm)
                    else -> Settings(vm)
                }
            }
        }
    }
    if (vm.importing && vm.confirmation == null && vm.busy.isEmpty() && vm.error == null) {
        AlertDialog(onDismissRequest = {}, title = { Text("Finish the pending import") },
            text = { Text("Close the staged save on the PS5 before continuing.") },
            confirmButton = { Button(onClick = vm::cancelImport) { Text("Close save") } })
    }
    if (vm.busy.isNotEmpty()) {
        AlertDialog(onDismissRequest = {}, confirmButton = {
            if (vm.waitingForManager) TextButton(onClick = vm::cancelConnection) { Text("Cancel") }
        }, title = { Text(vm.busy) }, text = {
            val progress = vm.progress
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                if (vm.waitingForManager) {
                    Text("Start SaveMgr on your PS5. Your library will open automatically once it responds.")
                }
                if (progress != null && progress.size > 0) {
                    LinearProgressIndicator(progress = { (progress.count.toFloat() / progress.size).coerceIn(0f, 1f) },
                        modifier = Modifier.fillMaxWidth())
                    Text("${sizeText(progress.count)} / ${sizeText(progress.size)}")
                } else {
                    LinearProgressIndicator(Modifier.fillMaxWidth())
                    if (progress != null) Text(sizeText(progress.count))
                }
            }
        })
    }
    vm.error?.let { message ->
        AlertDialog(onDismissRequest = { vm.error = null }, title = { Text("SaveMgr") }, text = { Text(message) },
            confirmButton = { TextButton(onClick = { vm.error = null }) { Text("Close") } })
    }
    vm.confirmation?.let { question ->
        val cancel = {
            vm.confirmation = null
            if (vm.importing) vm.cancelImport()
        }
        AlertDialog(onDismissRequest = cancel, title = { Text(question.title) }, text = { Text(question.message) },
            dismissButton = { TextButton(onClick = cancel) { Text("Cancel") } },
            confirmButton = { Button(onClick = { vm.confirmation = null; question.action() }) { Text("Confirm") } })
    }
    if (vm.busy.isEmpty()) vm.slots?.let { slots ->
        AlertDialog(onDismissRequest = vm::discardArchive, title = { Text("Select a save slot") },
            text = {
                LazyColumn(Modifier.heightIn(max = 360.dp)) {
                    items(slots) { slot ->
                        TextButton(onClick = { vm.selectSlot(slot) }) { Text(slot.label) }
                    }
                }
            }, confirmButton = { TextButton(onClick = vm::discardArchive) { Text("Cancel") } })
    }
    vm.usb?.let { drives ->
        AlertDialog(onDismissRequest = { vm.usb = null }, title = { Text("Choose USB drive") },
            text = { Column { drives.forEach { drive ->
                TextButton(onClick = { vm.usb = null; vm.dumpUsb(drive) }) { Text("USB $drive") }
            } } }, confirmButton = { TextButton(onClick = { vm.usb = null }) { Text("Cancel") } })
    }
}

@Composable
private fun Title(value: String) {
    Text(value, fontSize = 28.sp, fontWeight = FontWeight.Bold, letterSpacing = (-0.8).sp,
        modifier = Modifier.padding(vertical = 10.dp))
}

@Composable
private fun Caption(value: String) {
    Text(value, color = Muted, fontSize = 14.sp, lineHeight = 20.sp)
}

@Composable
private fun RowScope.Info(title: String, detail: String) {
    Column(Modifier.weight(1f)) {
        Text(title, fontWeight = FontWeight.SemiBold, maxLines = 2, overflow = TextOverflow.Ellipsis)
        Caption(detail)
    }
}

@Composable
private fun Tile(icon: ImageVector, title: String, detail: String, click: () -> Unit) {
    Surface(onClick = click, color = Panel, shape = RoundedCornerShape(18.dp), modifier = Modifier.fillMaxWidth()) {
        Row(Modifier.padding(15.dp), verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(14.dp)) {
            Box(Modifier.size(46.dp).background(Color(0xff282b4a), RoundedCornerShape(14.dp)), contentAlignment = Alignment.Center) {
                Icon(icon, null, tint = Accent)
            }
            Info(title, detail)
            Icon(Icons.AutoMirrored.Rounded.KeyboardArrowRight, null, tint = Muted)
        }
    }
}

@Composable
private fun Primary(text: String, enabled: Boolean = true, action: () -> Unit) {
    Button(onClick = action, enabled = enabled, shape = RoundedCornerShape(14.dp),
        modifier = Modifier.fillMaxWidth().heightIn(min = 51.dp)) { Text(text, fontWeight = FontWeight.SemiBold) }
}

@Composable
private fun DiscoveryScreen(vm: ManagerModel) {
    var manual by remember { mutableStateOf(false) }
    var address by remember { mutableStateOf(vm.lastHost) }
    LazyColumn(verticalArrangement = Arrangement.spacedBy(16.dp), contentPadding = PaddingValues(vertical = 24.dp)) {
        item {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Image(painterResource(R.drawable.garlic), null, Modifier.size(38.dp))
                Text("GarlicSaveMgr", fontWeight = FontWeight.Bold, fontSize = 20.sp)
            }
        }
        item {
            Box(Modifier.fillMaxWidth().clip(RoundedCornerShape(26.dp))
                .background(Brush.linearGradient(listOf(Color(0xff2b2855), Color(0xff171f36))))
                .padding(22.dp)) {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Icon(Icons.Rounded.LocationOn, null, tint = Mint, modifier = Modifier.size(32.dp))
                    Title("Choose your PS5")
                    Caption("Start SaveMgr on your console. Keep your phone and PS5 on the same trusted Wi-Fi network.")
                    if (vm.searching) {
                        LinearProgressIndicator(Modifier.fillMaxWidth(), color = Mint)
                        Caption("Looking for consoles…")
                    }
                }
            }
        }
        items(vm.consoles, key = { it.host }) { console ->
            Tile(Icons.Rounded.PlayArrow, console.label, console.host) { vm.connect(console) }
        }
        if (vm.lastHost.isNotBlank() && vm.consoles.none { it.host == vm.lastHost }) item {
            Tile(Icons.Rounded.DateRange, "Last connected", vm.lastHost) { vm.connect(Console(vm.lastHost, "PS5")) }
        }
        item {
            if (!vm.searching && vm.consoles.isEmpty()) Caption("No PS5 found. Check your Wi-Fi or enter the address manually.")
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                TextButton(onClick = vm::discover, enabled = !vm.searching) { Text("Scan again") }
                TextButton(onClick = { manual = !manual }) { Text(if (manual) "Hide address" else "Enter IP address") }
            }
        }
        if (manual) item {
            OutlinedTextField(address, { address = it }, label = { Text("PS5 local IP address") }, singleLine = true,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri), modifier = Modifier.fillMaxWidth())
            Spacer(Modifier.height(12.dp))
            Primary("Connect", privateAddress(address.trim())) { vm.connect(Console(address.trim(), "PS5")) }
        }
    }
}

@Composable
private fun Header(vm: ManagerModel) {
    var profiles by remember { mutableStateOf(false) }
    Row(Modifier.fillMaxWidth().padding(vertical = 10.dp), verticalAlignment = Alignment.CenterVertically) {
        Image(painterResource(R.drawable.garlic), null, Modifier.size(36.dp))
        Column(Modifier.weight(1f).padding(start = 8.dp)) {
            Text(vm.console!!.label, maxLines = 1, overflow = TextOverflow.Ellipsis, fontWeight = FontWeight.Bold)
            Text("Connected", fontSize = 12.sp, color = Mint)
        }
        Box {
            TextButton(onClick = { profiles = true }, enabled = !vm.mounted && vm.selected == null && vm.tool == null) {
                Text(vm.profile!!.name, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.widthIn(max = 115.dp))
                Icon(Icons.Rounded.ArrowDropDown, "Select profile")
            }
            DropdownMenu(profiles, { profiles = false }) {
                vm.library.profiles.forEach { person ->
                    DropdownMenuItem(text = { Text(person.name) }, onClick = { profiles = false; vm.selectProfile(person) })
                }
            }
        }
    }
}

@Composable
private fun Search(value: String, onChange: (String) -> Unit, hint: String) {
    OutlinedTextField(value, onChange, placeholder = { Text(hint, color = Muted) }, singleLine = true,
        shape = RoundedCornerShape(16.dp), leadingIcon = { Icon(Icons.Rounded.Search, null) },
        trailingIcon = { if (value.isNotEmpty()) IconButton(onClick = { onChange("") }) { Icon(Icons.Rounded.Clear, "Clear") } },
        modifier = Modifier.fillMaxWidth())
}

@Composable
private fun LibraryScreen(vm: ManagerModel, state: LazyListState, expanded: MutableMap<String, Boolean>) {
    val games = remember(vm.library, vm.profile, vm.platform, vm.source, vm.search) {
        vm.library.games(vm.profile!!.id, vm.platform, vm.source, vm.search)
    }
    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        state = state,
        verticalArrangement = Arrangement.spacedBy(10.dp),
        contentPadding = PaddingValues(bottom = 16.dp)
    ) {
        item(key = "heading") {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Title("My saves")
                Spacer(Modifier.weight(1f))
                IconButton(onClick = vm::refresh) { Icon(Icons.Rounded.Refresh, "Refresh saves", tint = Accent) }
            }
        }
        item(key = "search") { Search(vm.search, { vm.search = it }, "Game, title ID or slot") }
        item(key = "filters") {
            Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                listOf("All", "PS5", "PS4").forEach { option ->
                    FilterChip(vm.platform == option, { vm.platform = option }, label = { Text(option) })
                }
                listOf("Console", "USB", "Backup").forEach { option ->
                    FilterChip(vm.source == option, { vm.source = if (vm.source == option) "All" else option },
                        label = { Text(option) })
                }
            }
        }
        item(key = "count") {
            val count = games.sumOf { it.saves.size }
            Caption(if (count == 1) "1 save" else "$count saves")
        }
        if (games.isEmpty()) item { Caption("No saves match this profile and filter.") }
        for (group in games) {
            val open = expanded[group.key] ?: vm.search.isNotBlank()
            item(key = "game:${group.key}") {
                val game = group.game
                val count = group.saves.size
                val slots = if (count == 1) "1 save" else "$count saves"
                Surface(onClick = { expanded[group.key] = !open }, color = Panel,
                    shape = RoundedCornerShape(18.dp), modifier = Modifier.fillMaxWidth()) {
                    Row(Modifier.padding(15.dp), verticalAlignment = Alignment.CenterVertically) {
                        Info(game.title, "${game.platform} · ${game.titleId} · $slots")
                        Icon(if (open) Icons.Rounded.KeyboardArrowUp else Icons.Rounded.KeyboardArrowDown,
                            if (open) "Collapse saves" else "Expand saves", tint = Accent)
                    }
                }
            }
            if (open) {
                items(group.saves, key = { "save:${it.index}" }) { save ->
                    Box(Modifier.padding(start = 16.dp)) {
                        Tile(Icons.AutoMirrored.Rounded.List, save.name.removePrefix("sdimg_"), save.source) {
                            vm.open(save)
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun Details(vm: ManagerModel, save: Save) {
    var replace by remember { mutableStateOf<String?>(null) }
    val upload = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri -> vm.addFile(uri, replace) }
    LazyColumn(verticalArrangement = Arrangement.spacedBy(12.dp), contentPadding = PaddingValues(bottom = 24.dp)) {
        item {
            TextButton(onClick = { if (vm.mounted) vm.finishMount() else vm.selected = null }) {
                Icon(Icons.AutoMirrored.Rounded.ArrowBack, null)
                Text(if (vm.mounted) " Close save" else " Library")
            }
            Title(save.title)
            Caption("${save.titleId} · ${save.platform} · ${save.source}")
            Text(save.name, color = Accent, modifier = Modifier.padding(top = 8.dp))
        }
        if (!vm.mounted) {
            item { Primary("Browse files", action = vm::mount) }
            if (save.usb) item { Primary("Import to PS5") { vm.importUsb(save) } }
            item {
                Tile(Icons.AutoMirrored.Rounded.ArrowForward, "Download encrypted", "Original save image") {
                    vm.pending = Transfer(save.fileName + if (save.platform == "PS4") ".zip" else "", "/api/download_raw?idx=${save.index}")
                }
            }
            item {
                Tile(Icons.Rounded.Share, "Back up to cloud", "Use the destination configured on your PS5", vm::backup)
            }
            item { Tile(Icons.AutoMirrored.Rounded.ExitToApp, "Copy to USB", "Choose a drive connected to the console", vm::usbList) }
            item {
                Tile(Icons.AutoMirrored.Rounded.List, "Export game", "All save slots for this title") {
                    vm.pending = Transfer("${save.titleId}_saves.zip", "/api/export_title?id=${query(save.titleId)}&uid=${query(save.user)}")
                }
            }
            item {
                Tile(Icons.AutoMirrored.Rounded.List, "Export decrypted game", "All slots as a ZIP") {
                    vm.pending = Transfer("${save.titleId}_decrypted.zip", "/api/export_title_dec?id=${query(save.titleId)}&uid=${query(save.user)}")
                }
            }
            item { TextButton(onClick = { vm.delete(save) }) { Text("Delete save", color = MaterialTheme.colorScheme.error) } }
        } else {
            item {
                Primary("Download decrypted ZIP") { vm.pending = Transfer(save.fileName + ".zip", "/api/download") }
                TextButton(onClick = { replace = null; upload.launch(arrayOf("*/*")) }) { Text("Add file") }
            }
            items(vm.files) { file ->
                Tile(Icons.Rounded.Create, file.name, "${sizeText(file.size)} · Tap to replace") {
                    vm.confirmation = Confirmation("Replace file?", "Choose a replacement for ${file.name}.") {
                        replace = file.name
                        upload.launch(arrayOf("*/*"))
                    }
                }
                Row {
                    TextButton(onClick = { vm.pending = Transfer(file.name.substringAfterLast('/'), "/api/download_file?name=${query(file.name)}") }) {
                        Text("Download file")
                    }
                    TextButton(onClick = { vm.deleteFile(file) }) { Text("Delete", color = MaterialTheme.colorScheme.error) }
                }
            }
        }
    }
}

@Composable
private fun Tools(vm: ManagerModel) {
    Title("Save tools")
    Column(verticalArrangement = Arrangement.spacedBy(12.dp), modifier = Modifier.verticalScroll(rememberScrollState())) {
        Tile(Icons.Rounded.Add, "Import", "Install a save on ${vm.profile!!.name}") { vm.tool = Tool.Import }
        Tile(Icons.Rounded.CheckCircle, "Decrypt", "Export a save as a ZIP") { vm.tool = Tool.Decrypt }
        Tile(Icons.Rounded.Lock, "Encrypt", "Create a save from a decrypted ZIP") { vm.tool = Tool.Encrypt }
        Tile(Icons.Rounded.Person, "Resign", "Change the account ID on a save") { vm.tool = Tool.Resign }
    }
}

@Composable
private fun ToolScreen(vm: ManagerModel, tool: Tool) {
    var chosen by remember { mutableStateOf(emptyList<Uri>()) }
    val target = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("*/*")) { uri ->
        vm.runTool(tool, chosen, uri)
    }
    val choose = rememberLauncherForActivityResult(ActivityResultContracts.OpenMultipleDocuments()) { chosen = it }
    val archive = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) vm.previewArchive(file = uri)
    }
    Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(14.dp)) {
        TextButton(onClick = { vm.tool = null }) { Text("Back to tools") }
        Title(tool.label)
        Caption(if (tool == Tool.Encrypt) "Choose one decrypted ZIP." else "Choose a PS5 save image. For PS4, select the image and matching .bin file together.")
        if (tool == Tool.Import) {
            Caption("Destination: ${vm.profile!!.name}")
            Primary("Choose a ZIP archive") { archive.launch(arrayOf("application/zip", "application/octet-stream")) }
        }
        if (tool == Tool.Resign || tool == Tool.Encrypt) {
            OutlinedTextField(vm.account, { vm.account = it.trim().take(16) }, singleLine = true,
                label = { Text(if (tool == Tool.Encrypt) "Account ID (optional)" else "Account ID") }, modifier = Modifier.fillMaxWidth())
            TextButton(onClick = vm::useCurrentAccount) { Text("Use active PS5 account") }
        }
        OutlinedButton(onClick = { choose.launch(arrayOf("*/*")) }, modifier = Modifier.fillMaxWidth()) {
            Text(if (chosen.isEmpty()) "Choose files" else "Choose different files")
        }
        chosen.forEach { Caption(it.lastPathSegment.orEmpty().substringAfterLast('/')) }
        Primary(tool.label, chosen.isNotEmpty() && (tool != Tool.Resign || vm.account.length == 16)) {
            if (tool == Tool.Import) vm.runTool(tool, chosen, null)
            else target.launch(when {
                tool == Tool.Decrypt -> "decrypted.zip"
                tool == Tool.Encrypt || chosen.size == 2 -> "encrypted.zip"
                else -> "resigned-save"
            })
        }
    }
}

@Composable
private fun Online(vm: ManagerModel) {
    val context = LocalContext.current
    Title("Online saves")
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        listOf("Save DB", "My backups").forEachIndexed { index, name ->
            FilterChip(vm.catalog == (index == 0), {
                vm.catalog = index == 0
                vm.online = null
                vm.page = 1
                vm.code = null
                vm.loadOnline()
            }, label = { Text(name) })
        }
    }
    val list = vm.online
    if (list == null) {
        Primary("Load saves", action = vm::loadOnline)
        return
    }
    if (!list.connected) {
        Caption("Connect ${vm.profile!!.name} to GarlicSaves to access ${if (vm.catalog) "the community library" else "your backups"}.")
        Spacer(Modifier.height(16.dp))
        val code = vm.code
        if (code == null) Primary("Connect to GarlicSaves", action = vm::link)
        else {
            Title(code)
            Primary("Approve in browser") {
                try {
                    context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse("https://garlicsaves.com/device?code=${query(code)}")))
                } catch (_: android.content.ActivityNotFoundException) {
                    vm.error = "Open garlicsaves.com/device in a browser and enter the code."
                }
            }
            TextButton(onClick = vm::checkLink) { Text("Check approval") }
        }
        return
    }
    if (vm.catalog) {
        Search(vm.onlineQuery, { vm.onlineQuery = it }, "Game, title ID or description")
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween) {
            TextButton(onClick = { vm.page = 1; vm.loadOnline() }) { Text("Search Save DB") }
            Caption("Page ${vm.page}")
        }
    } else Caption(list.info)
    LazyColumn(verticalArrangement = Arrangement.spacedBy(12.dp), contentPadding = PaddingValues(vertical = 14.dp)) {
        if (list.entries.isEmpty()) item { Caption("No saves found.") }
        items(list.entries, key = { it.id }) { row ->
            OnlineCard(row, vm.catalog, { vm.onlineDownload(row) }, { vm.previewArchive(row) })
        }
        item {
            if (vm.catalog) Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                TextButton(onClick = { vm.page--; vm.loadOnline() }, enabled = vm.page > 1) { Text("Previous") }
                TextButton(onClick = { vm.page++; vm.loadOnline() }, enabled = list.more) { Text("Next") }
            }
            TextButton(onClick = vm::unlink) { Text("Disconnect GarlicSaves") }
        }
    }
}

@Composable
private fun OnlineCard(row: OnlineSave, catalog: Boolean, download: () -> Unit, restore: () -> Unit) {
    var details by remember(row.id) { mutableStateOf(false) }
    val canRestore = catalog || row.title.endsWith(".zip", true)
    val description = row.detail.trim().ifBlank { "No description provided." }
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(18.dp),
        color = Panel,
        border = BorderStroke(1.dp, Line)
    ) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(9.dp)) {
                if (catalog) {
                    val ps5 = row.titleId.startsWith("PPSA")
                    val tint = if (ps5) Mint else Accent
                    Text(if (ps5) "PS5" else "PS4", color = tint, fontWeight = FontWeight.Bold, fontSize = 12.sp,
                        modifier = Modifier.background(tint.copy(alpha = 0.12f), RoundedCornerShape(7.dp))
                            .padding(horizontal = 8.dp, vertical = 4.dp))
                }
                Text(row.titleId, color = Muted, fontSize = 13.sp, maxLines = 1,
                    overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f))
                if (catalog) Text("${row.score} pts", color = Muted, fontSize = 13.sp, maxLines = 1)
                else Caption(row.detail)
            }
            Column(Modifier.fillMaxWidth().clickable(onClickLabel = "Read save details") { details = true }) {
                Text(row.title, fontWeight = FontWeight.SemiBold, fontSize = 18.sp, lineHeight = 23.sp,
                    minLines = 2, maxLines = 2, overflow = TextOverflow.Ellipsis)
                if (catalog) {
                    val preview = remember(description) { formatDescription(description, preview = true) }
                    Text(preview.text, fontSize = 14.sp, lineHeight = 20.sp,
                        color = Muted, minLines = 3, maxLines = 3, overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.padding(top = 6.dp))
                }
            }
            HorizontalDivider(color = Line)
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                OutlinedButton(onClick = download, modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                    shape = RoundedCornerShape(12.dp), border = BorderStroke(1.dp, Color(0xff454d65)),
                    contentPadding = PaddingValues(horizontal = 6.dp, vertical = 10.dp)) {
                    Text(if (catalog || canRestore) "Download ZIP" else "Download")
                }
                if (canRestore) {
                    Button(onClick = restore, modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                        shape = RoundedCornerShape(12.dp), contentPadding = PaddingValues(horizontal = 6.dp, vertical = 10.dp)) {
                        Text(if (catalog) "Import" else "Restore", fontWeight = FontWeight.SemiBold)
                    }
                }
            }
        }
    }
    if (details) {
        AlertDialog(onDismissRequest = { details = false }, title = { Text(row.title) },
            text = {
                Column(Modifier.heightIn(max = 360.dp).verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Caption(row.titleId)
                    val formatted = remember(description) { formatDescription(description, preview = false) }
                    Text(formatted.text, lineHeight = 22.sp)
                    val context = LocalContext.current
                    formatted.links.forEach { link ->
                        TextButton(onClick = {
                            try {
                                context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(link)))
                            } catch (_: android.content.ActivityNotFoundException) {
                                android.widget.Toast.makeText(context, "No browser available", android.widget.Toast.LENGTH_SHORT).show()
                            }
                        }) {
                            Text(link, maxLines = 2, overflow = TextOverflow.Ellipsis)
                        }
                    }
                }
            }, confirmButton = { TextButton(onClick = { details = false }) { Text("Close") } })
    }
}

@Composable
private fun Settings(vm: ManagerModel) {
    Title("Settings")
    Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
        Caption("Console")
        Text(vm.console!!.label, fontSize = 20.sp, fontWeight = FontWeight.Bold)
        Caption("${vm.console!!.host} · Port 8082")
        Caption("SaveMgr uses local HTTP. Only connect on a trusted network.")
        Primary("Change console", action = vm::disconnect)
        OutlinedButton(onClick = vm::refresh, modifier = Modifier.fillMaxWidth()) { Text("Refresh library") }
    }
}
