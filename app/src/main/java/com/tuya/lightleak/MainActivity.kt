package com.tuya.lightleak

import android.Manifest
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.IBinder
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Clear
import androidx.compose.material.icons.filled.Done
import androidx.compose.material.icons.filled.FlashOn
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.SaveAlt
import androidx.compose.material.icons.filled.Stop
import androidx.compose.material.icons.filled.Storage
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExposedDropdownMenuBox
import androidx.compose.material3.ExposedDropdownMenuDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import com.tuya.lightleak.exploit.ChipConfig
import com.tuya.lightleak.exploit.LightleakExploit
import com.tuya.lightleak.exploit.LightleakService
import com.tuya.lightleak.ui.theme.TuyaLightleakTheme
import java.io.File
import java.io.FileOutputStream

class MainActivity : ComponentActivity() {

    private var service: LightleakService? = null
    private val serviceConnection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, binder: IBinder?) {
            service = (binder as LightleakService.LocalBinder).getService()
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            service = null
        }
    }

    private val permissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions()
    ) { permissions ->
        val allGranted = permissions.all { it.value }
        if (!allGranted) {
            Toast.makeText(this, "Permissions required for exploit", Toast.LENGTH_LONG).show()
        }
    }

    private var selectedFirmwareUri: Uri? = null

    private val filePickerLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        uri?.let {
            selectedFirmwareUri = it
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        requestPermissions()

        val intent = Intent(this, LightleakService::class.java)
        bindService(intent, serviceConnection, Context.BIND_AUTO_CREATE)

        setContent {
            TuyaLightleakTheme {
                MainScreen(
                    service = service,
                    selectedFirmwareUri = selectedFirmwareUri,
                    onRequestStart = { config ->
                        startExploitService(config)
                    },
                    onRequestStop = {
                        stopExploitService()
                    },
                    onPickFile = {
                        filePickerLauncher.launch(arrayOf("*/*"))
                    }
                )
            }
        }
    }

    override fun onDestroy() {
        super.onDestroy()
        unbindService(serviceConnection)
    }

    private fun requestPermissions() {
        val permissions = mutableListOf(
            Manifest.permission.ACCESS_FINE_LOCATION,
            Manifest.permission.ACCESS_COARSE_LOCATION
        )

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            permissions.add(Manifest.permission.POST_NOTIFICATIONS)
            permissions.add(Manifest.permission.NEARBY_WIFI_DEVICES)
        }

        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
            permissions.add(Manifest.permission.WRITE_EXTERNAL_STORAGE)
        }

        permissionLauncher.launch(permissions.toTypedArray())
    }

    private fun startExploitService(config: LightleakExploit.Config) {
        // Copy firmware file to cache if flashing
        val finalConfig = if (config.mode == LightleakExploit.Mode.FLASH && selectedFirmwareUri != null) {
            val inputStream = contentResolver.openInputStream(selectedFirmwareUri!!)
            val cacheFile = File(cacheDir, "firmware_to_flash.bin")
            FileOutputStream(cacheFile).use { output ->
                inputStream?.copyTo(output)
            }
            inputStream?.close()
            config.copy(firmwareFile = cacheFile)
        } else {
            config
        }

        val intent = Intent(this, LightleakService::class.java).apply {
            action = LightleakService.ACTION_START_EXPLOIT
            putExtra(LightleakService.EXTRA_CHIP_TYPE, finalConfig.chipType.name)
            putExtra(LightleakService.EXTRA_SSID, finalConfig.hotspotSsid)
            // Pass mode and firmware path via extras
            putExtra("mode", finalConfig.mode.name)
            finalConfig.firmwareFile?.let { putExtra("firmware_path", it.absolutePath) }
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(intent)
        } else {
            startService(intent)
        }
    }

    private fun stopExploitService() {
        val intent = Intent(this, LightleakService::class.java).apply {
            action = LightleakService.ACTION_STOP_EXPLOIT
        }
        startService(intent)
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun MainScreen(
    service: LightleakService?,
    selectedFirmwareUri: Uri?,
    onRequestStart: (LightleakExploit.Config) -> Unit,
    onRequestStop: () -> Unit,
    onPickFile: () -> Unit
) {
    val context = LocalContext.current

    // Service state
    val exploitState by service?.state?.collectAsState(initial = LightleakExploit.State.Idle)
        ?: remember { mutableStateOf(LightleakExploit.State.Idle) }
    val progress by service?.progress?.collectAsState(initial = 0)
        ?: remember { mutableStateOf(0) }
    val logs by service?.logMessages?.collectAsState(initial = emptyList())
        ?: remember { mutableStateOf(emptyList()) }

    // UI state
    var ssid by remember { mutableStateOf("LightleakAP") }
    var expanded by remember { mutableStateOf(false) }
    var selectedChip by remember { mutableStateOf("BK7231T") }
    var selectedMode by remember { mutableStateOf(LightleakExploit.Mode.DUMP) }
    var firmwareFileName by remember { mutableStateOf<String?>(null) }

    val isRunning = exploitState !is LightleakExploit.State.Idle &&
            exploitState !is LightleakExploit.State.Complete &&
            exploitState !is LightleakExploit.State.Error

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Tuya Lightleak") },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.primary,
                    titleContentColor = MaterialTheme.colorScheme.onPrimary
                )
            )
        }
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            // Info card
            InfoCard()

            // Mode selection
            Card(
                modifier = Modifier.fillMaxWidth(),
                elevation = CardDefaults.cardElevation(defaultElevation = 4.dp)
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    Text(
                        text = "Operation Mode",
                        style = MaterialTheme.typography.titleMedium
                    )

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        FilterChip(
                            selected = selectedMode == LightleakExploit.Mode.DUMP,
                            onClick = { selectedMode = LightleakExploit.Mode.DUMP },
                            label = { Text("Dump Firmware") },
                            leadingIcon = {
                                Icon(Icons.Default.SaveAlt, contentDescription = null, modifier = Modifier.size(18.dp))
                            },
                            enabled = !isRunning
                        )

                        FilterChip(
                            selected = selectedMode == LightleakExploit.Mode.FLASH,
                            onClick = { selectedMode = LightleakExploit.Mode.FLASH },
                            label = { Text("Flash Firmware") },
                            leadingIcon = {
                                Icon(Icons.Default.FlashOn, contentDescription = null, modifier = Modifier.size(18.dp))
                            },
                            enabled = !isRunning
                        )
                    }
                }
            }

            // Configuration section
            Card(
                modifier = Modifier.fillMaxWidth(),
                elevation = CardDefaults.cardElevation(defaultElevation = 4.dp)
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    Text(
                        text = "Configuration",
                        style = MaterialTheme.typography.titleMedium
                    )

                    // SSID input
                    OutlinedTextField(
                        value = ssid,
                        onValueChange = { ssid = it },
                        label = { Text("Hotspot SSID") },
                        modifier = Modifier.fillMaxWidth(),
                        singleLine = true,
                        enabled = !isRunning
                    )

                    // Chip type dropdown
                    ExposedDropdownMenuBox(
                        expanded = expanded,
                        onExpandedChange = { expanded = it && !isRunning },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        OutlinedTextField(
                            value = selectedChip,
                            onValueChange = {},
                            readOnly = true,
                            label = { Text("Chip Type") },
                            trailingIcon = {
                                ExposedDropdownMenuDefaults.TrailingIcon(expanded = expanded)
                            },
                            modifier = Modifier.menuAnchor().fillMaxWidth(),
                            enabled = !isRunning
                        )

                        ExposedDropdownMenu(
                            expanded = expanded,
                            onDismissRequest = { expanded = false }
                        ) {
                            DropdownMenuItem(
                                text = { Text("BK7231T") },
                                onClick = {
                                    selectedChip = "BK7231T"
                                    expanded = false
                                }
                            )
                            DropdownMenuItem(
                                text = { Text("BK7231N (experimental)") },
                                onClick = {
                                    selectedChip = "BK7231N"
                                    expanded = false
                                }
                            )
                        }
                    }

                    // Firmware file selection (for flash mode)
                    if (selectedMode == LightleakExploit.Mode.FLASH) {
                        OutlinedButton(
                            onClick = onPickFile,
                            modifier = Modifier.fillMaxWidth(),
                            enabled = !isRunning
                        ) {
                            Icon(Icons.Default.Storage, contentDescription = null)
                            Spacer(modifier = Modifier.width(8.dp))
                            Text(
                                text = firmwareFileName ?: "Select Firmware File",
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }
                }
            }

            // Status card
            Card(
                modifier = Modifier.fillMaxWidth(),
                elevation = CardDefaults.cardElevation(defaultElevation = 4.dp)
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    Text(
                        text = "Status",
                        style = MaterialTheme.typography.titleMedium
                    )

                    StatusIndicator(exploitState)

                    if (isRunning) {
                        LinearProgressIndicator(
                            progress = { progress / 100f },
                            modifier = Modifier.fillMaxWidth()
                        )
                        Text(
                            text = "$progress%",
                            style = MaterialTheme.typography.bodyMedium,
                            modifier = Modifier.fillMaxWidth(),
                            textAlign = TextAlign.End
                        )
                    }
                }
            }

            // Action buttons
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Button(
                    onClick = {
                        val chipType = if (selectedChip == "BK7231N") {
                            ChipConfig.Type.BK7231N
                        } else {
                            ChipConfig.Type.BK7231T
                        }

                        val config = LightleakExploit.Config(
                            mode = selectedMode,
                            chipType = chipType,
                            hotspotSsid = ssid
                        )
                        onRequestStart(config)
                    },
                    modifier = Modifier.weight(1f),
                    enabled = !isRunning && (selectedMode == LightleakExploit.Mode.DUMP || selectedFirmwareUri != null),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = if (selectedMode == LightleakExploit.Mode.FLASH)
                            MaterialTheme.colorScheme.error
                        else
                            MaterialTheme.colorScheme.primary
                    )
                ) {
                    Icon(
                        if (selectedMode == LightleakExploit.Mode.FLASH) Icons.Default.FlashOn else Icons.Default.PlayArrow,
                        contentDescription = null
                    )
                    Spacer(modifier = Modifier.size(8.dp))
                    Text(if (selectedMode == LightleakExploit.Mode.FLASH) "Flash" else "Dump")
                }

                Button(
                    onClick = {
                        service?.clearLogs()
                    },
                    modifier = Modifier.weight(1f),
                    enabled = logs.isNotEmpty(),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = MaterialTheme.colorScheme.secondary
                    )
                ) {
                    Icon(Icons.Default.Clear, contentDescription = null)
                    Spacer(modifier = Modifier.size(8.dp))
                    Text("Clear Logs")
                }
            }

            if (isRunning) {
                Button(
                    onClick = onRequestStop,
                    modifier = Modifier.fillMaxWidth(),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = MaterialTheme.colorScheme.error
                    )
                ) {
                    Icon(Icons.Default.Stop, contentDescription = null)
                    Spacer(modifier = Modifier.size(8.dp))
                    Text("Stop")
                }
            }

            // Log output
            Card(
                modifier = Modifier
                    .fillMaxWidth()
                    .weight(1f),
                elevation = CardDefaults.cardElevation(defaultElevation = 4.dp)
            ) {
                Column(
                    modifier = Modifier.fillMaxSize()
                ) {
                    Text(
                        text = "Log Output",
                        style = MaterialTheme.typography.titleMedium,
                        modifier = Modifier.padding(16.dp)
                    )

                    val listState = rememberLazyListState()

                    LazyColumn(
                        state = listState,
                        modifier = Modifier
                            .fillMaxSize()
                            .padding(horizontal = 8.dp),
                        verticalArrangement = Arrangement.spacedBy(2.dp)
                    ) {
                        items(logs) { log ->
                            Text(
                                text = log,
                                style = MaterialTheme.typography.bodySmall,
                                fontFamily = FontFamily.Monospace,
                                modifier = Modifier.fillMaxWidth()
                            )
                        }
                    }

                    DisposableEffect(logs.size) {
                        if (logs.isNotEmpty()) {
                            listState.animateScrollToItem(logs.size - 1)
                        }
                        onDispose { }
                    }
                }
            }
        }
    }
}

@Composable
fun InfoCard() {
    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(
            containerColor = MaterialTheme.colorScheme.surfaceVariant
        )
    ) {
        Row(
            modifier = Modifier.padding(16.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Icon(
                Icons.Default.Info,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary,
                modifier = Modifier.size(32.dp)
            )
            Spacer(modifier = Modifier.size(16.dp))
            Column {
                Text(
                    text = "Tuya Lightleak for Android",
                    style = MaterialTheme.typography.titleMedium
                )
                Text(
                    text = "Dump or flash firmware on BK7231T/BK7231N devices",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
    }
}

@Composable
fun StatusIndicator(state: LightleakExploit.State) {
    val (color, text, icon) = when (state) {
        is LightleakExploit.State.Idle -> Triple(Color.Gray, "Idle", Icons.Default.Info)
        is LightleakExploit.State.StartingHotspot -> Triple(Color(0xFF2196F3), "Starting hotspot: ${state.ssid}", Icons.Default.Info)
        is LightleakExploit.State.WaitingForDevice -> Triple(Color(0xFFFF9800), "Waiting for device...", Icons.Default.Info)
        is LightleakExploit.State.DeviceConnected -> Triple(Color(0xFF4CAF50), "Device connected: ${state.mac}", Icons.Default.Done)
        is LightleakExploit.State.WaitingForStager -> Triple(Color(0xFFFF9800), "Initializing stager (${state.attempts})", Icons.Default.Info)
        is LightleakExploit.State.StagerReady -> Triple(Color(0xFF4CAF50), "Stager ready", Icons.Default.Done)
        is LightleakExploit.State.DetectingBootloader -> Triple(Color(0xFF2196F3), "Detecting bootloader", Icons.Default.Info)
        is LightleakExploit.State.BootloaderDetected -> Triple(Color(0xFF4CAF50), "Bootloader: ${state.profile}", Icons.Default.Done)
        is LightleakExploit.State.ErasingFlash -> Triple(Color(0xFFFF9800), "Erasing flash: 0x${state.offset.toString(16)}", Icons.Default.FlashOn)
        is LightleakExploit.State.WritingFirmware -> Triple(Color(0xFF9C27B0), "Writing firmware: 0x${state.offset.toString(16)}", Icons.Default.FlashOn)
        is LightleakExploit.State.ReadingFirmware -> Triple(Color(0xFF2196F3), "Reading firmware: 0x${state.offset.toString(16)}", Icons.Default.SaveAlt)
        is LightleakExploit.State.VerifyingFlash -> Triple(Color(0xFF2196F3), "Verifying...", Icons.Default.Done)
        is LightleakExploit.State.Complete -> Triple(Color(0xFF4CAF50), "Complete: ${state.file}", Icons.Default.Done)
        is LightleakExploit.State.Error -> Triple(Color(0xFFF44336), "Error: ${state.message}", Icons.Default.Clear)
    }

    Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        Box(
            modifier = Modifier
                .size(12.dp)
                .clip(RoundedCornerShape(6.dp))
                .background(color)
        )
        Icon(
            icon,
            contentDescription = null,
            modifier = Modifier.size(16.dp),
            tint = color
        )
        Text(
            text = text,
            style = MaterialTheme.typography.bodyMedium,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f)
        )

        if (state is LightleakExploit.State.WaitingForDevice ||
            state is LightleakExploit.State.WaitingForStager ||
            state is LightleakExploit.State.DetectingBootloader ||
            state is LightleakExploit.State.ReadingFirmware ||
            state is LightleakExploit.State.WritingFirmware ||
            state is LightleakExploit.State.ErasingFlash ||
            state is LightleakExploit.State.VerifyingFlash
        ) {
            CircularProgressIndicator(
                modifier = Modifier.size(16.dp),
                strokeWidth = 2.dp
            )
        }
    }
}
