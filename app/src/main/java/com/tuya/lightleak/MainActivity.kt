package com.tuya.lightleak

import android.Manifest
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.content.pm.PackageManager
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
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Clear
import androidx.compose.material.icons.filled.FlashOn
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Stop
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExposedDropdownMenuBox
import androidx.compose.material3.ExposedDropdownMenuDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import com.tuya.lightleak.exploit.LightleakExploit
import com.tuya.lightleak.exploit.LightleakService
import com.tuya.lightleak.ui.theme.TuyaLightleakTheme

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

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        // Request necessary permissions
        requestPermissions()

        // Bind to service
        val intent = Intent(this, LightleakService::class.java)
        bindService(intent, serviceConnection, Context.BIND_AUTO_CREATE)

        setContent {
            TuyaLightleakTheme {
                MainScreen(
                    service = service,
                    onRequestStart = { config ->
                        startExploitService(config)
                    },
                    onRequestStop = {
                        stopExploitService()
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
        val intent = Intent(this, LightleakService::class.java).apply {
            action = LightleakService.ACTION_START_EXPLOIT
            putExtra(LightleakService.EXTRA_CHIP_TYPE, config.chipType.name)
            putExtra(LightleakService.EXTRA_SSID, config.hotspotSsid)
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
    onRequestStart: (LightleakExploit.Config) -> Unit,
    onRequestStop: () -> Unit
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
            verticalArrangement = Arrangement.spacedBy(16.dp)
        ) {
            // Info card
            InfoCard()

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
                        val config = LightleakExploit.Config(
                            chipType = if (selectedChip == "BK7231N") {
                                com.tuya.lightleak.exploit.ExploitPacketBuilder.ChipType.BK7231N
                            } else {
                                com.tuya.lightleak.exploit.ExploitPacketBuilder.ChipType.BK7231T
                            },
                            hotspotSsid = ssid
                        )
                        onRequestStart(config)
                    },
                    modifier = Modifier.weight(1f),
                    enabled = !isRunning,
                    colors = ButtonDefaults.buttonColors(
                        containerColor = MaterialTheme.colorScheme.primary
                    )
                ) {
                    Icon(Icons.Default.PlayArrow, contentDescription = null)
                    Spacer(modifier = Modifier.size(8.dp))
                    Text("Start Exploit")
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
                    Text("Stop Exploit")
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

                    // Auto-scroll to bottom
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
                    text = "Dump and flash firmware for Tuya devices using the Lightleak exploit",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
    }
}

@Composable
fun StatusIndicator(state: LightleakExploit.State) {
    val (color, text) = when (state) {
        is LightleakExploit.State.Idle -> Color.Gray to "Idle"
        is LightleakExploit.State.StartingHotspot -> Color(0xFF2196F3) to "Starting hotspot: ${state.ssid}"
        is LightleakExploit.State.WaitingForDevice -> Color(0xFFFF9800) to "Waiting for device..."
        is LightleakExploit.State.DeviceConnected -> Color(0xFF4CAF50) to "Device connected: ${state.mac}"
        is LightleakExploit.State.WaitingForStager -> Color(0xFFFF9800) to "Initializing stager (${state.attempts})"
        is LightleakExploit.State.StagerReady -> Color(0xFF4CAF50) to "Stager ready"
        is LightleakExploit.State.DetectingBootloader -> Color(0xFF2196F3) to "Detecting bootloader"
        is LightleakExploit.State.WritingPayload -> Color(0xFF9C27B0) to "Writing payload"
        is LightleakExploit.State.ReadingFirmware -> Color(0xFF2196F3) to "Reading firmware: ${state.offset}/${state.total}"
        is LightleakExploit.State.Complete -> Color(0xFF4CAF50) to "Complete: ${state.dumpFile}"
        is LightleakExploit.State.Error -> Color(0xFFF44336) to "Error: ${state.message}"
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
        Text(
            text = text,
            style = MaterialTheme.typography.bodyMedium
        )

        if (state is LightleakExploit.State.WaitingForDevice ||
            state is LightleakExploit.State.WaitingForStager ||
            state is LightleakExploit.State.DetectingBootloader ||
            state is LightleakExploit.State.ReadingFirmware ||
            state is LightleakExploit.State.WritingPayload
        ) {
            CircularProgressIndicator(
                modifier = Modifier.size(16.dp),
                strokeWidth = 2.dp
            )
        }
    }
}
