package com.securecrypt.app

import android.graphics.Bitmap
import android.app.Activity
import android.content.Context
import android.content.ContextWrapper
import android.os.Bundle
import android.widget.Toast
import android.view.WindowManager
import androidx.fragment.app.FragmentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.CenterAlignedTopAppBar
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.saveable.rememberSaveableStateHolder
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight

class MainActivity : FragmentActivity() {
    // عند القفل لا يُركَّب Root أصلاً، فتُمسح الحقول (نصوص/كلمات سر) من الذاكرة ولا تظهر خلف القفل
    private var locked by mutableStateOf(false)

    override fun attachBaseContext(newBase: Context) {
        super.attachBaseContext(AppLanguage.wrap(newBase))
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        if (Privacy.blockScreenshots(this)) window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        clearShareCache()
        locked = AppLock.needsUnlock(this)
        setContent {
            SecureCryptTheme {
                if (locked) LockScreen(this@MainActivity) { locked = false } else Root()
            }
        }
    }

    override fun onStop() {
        super.onStop()
        AppLock.noteLeft()
    }

    override fun onStart() {
        super.onStart()
        if (!locked && AppLock.needsUnlock(this)) locked = true
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun Root() {
    val ctx = LocalContext.current
    val ring = remember { KeyRing(ctx) }
    var blockShots by remember { mutableStateOf(Privacy.blockScreenshots(ctx)) }
    var appLock by remember { mutableStateOf(AppLock.enabled(ctx)) }
    SideEffect {
        ctx.findActivity()?.window?.let { w ->
            if (blockShots) w.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
            else w.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
    }
    var tab by rememberSaveable { mutableIntStateOf(0) }
    var cover by remember { mutableStateOf<Bitmap?>(null) } // صورة مشتركة بين قسمي التعديل والإخفاء
    val holder = rememberSaveableStateHolder()
    val icons = listOf(AppIcons.Lock, AppIcons.EyeOff, AppIcons.Key, AppIcons.Image, AppIcons.Tools)
    val tabs = listOf(
        stringResource(R.string.tab_crypto), stringResource(R.string.tab_hide), stringResource(R.string.tab_keys),
        stringResource(R.string.tab_images), stringResource(R.string.tab_tools)
    )

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            CenterAlignedTopAppBar(
                title = { Text(stringResource(R.string.app_name), fontWeight = FontWeight.Bold) },
                colors = TopAppBarDefaults.centerAlignedTopAppBarColors(containerColor = MaterialTheme.colorScheme.background)
            )
        },
        bottomBar = {
            NavigationBar(containerColor = MaterialTheme.colorScheme.surface) {
                tabs.forEachIndexed { i, label ->
                    NavigationBarItem(
                        selected = tab == i, onClick = { tab = i },
                        icon = { Icon(icons[i], null) }, label = { Text(label) }
                    )
                }
            }
        }
    ) { pad ->
        androidx.compose.foundation.layout.Box(Modifier.padding(pad)) {
            holder.SaveableStateProvider(tab) {
                when (tab) {
                    0 -> CryptoScreen(ring)
                    1 -> HideScreen(ring, cover) { cover = it }
                    2 -> KeysScreen(ring)
                    3 -> ImageScreen { cover = it; tab = 1 }
                    else -> ToolsScreen(blockShots, { blockShots = it; Privacy.setBlockScreenshots(ctx, it) }, appLock) { want ->
                        if (want && !AppLock.available(ctx)) {
                            Toast.makeText(ctx, ctx.getString(R.string.applock_need_device_lock), Toast.LENGTH_LONG).show()
                        } else ctx.requireAuth(
                            if (want) ctx.getString(R.string.applock_confirm_enable) else ctx.getString(R.string.applock_confirm_disable)
                        ) {
                            AppLock.setEnabled(ctx, want); appLock = want
                            if (want) AppLock.markUnlocked()
                        }
                    }
                }
            }
        }
    }
}

private fun Context.findActivity(): Activity? {
    var c: Context = this
    while (c is ContextWrapper) { if (c is Activity) return c; c = c.baseContext }
    return null
}
