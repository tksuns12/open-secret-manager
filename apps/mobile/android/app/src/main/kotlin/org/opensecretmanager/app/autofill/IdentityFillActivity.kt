package org.opensecretmanager.app.autofill

import android.content.Intent
import android.graphics.Color
import android.graphics.drawable.ColorDrawable
import android.os.Bundle
import android.service.autofill.Dataset
import android.view.autofill.AutofillManager
import androidx.activity.compose.setContent
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.ExperimentalComposeUiApi
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.testTagsAsResourceId
import androidx.compose.ui.unit.dp
import org.opensecretmanager.app.BiometricUnlock
import org.opensecretmanager.app.Busy
import org.opensecretmanager.app.FingerprintPrompts
import org.opensecretmanager.app.Message
import org.opensecretmanager.app.OsmTheme
import org.opensecretmanager.app.ProtectedActivity
import org.opensecretmanager.app.Screen
import org.opensecretmanager.app.tr
import org.opensecretmanager.app.Unlock
import org.opensecretmanager.app.VaultApp
import org.opensecretmanager.app.VaultSession
import org.opensecretmanager.app.screenState
import org.opensecretmanager.vault.IdentityFill
import org.opensecretmanager.vault.ItemKind
import org.opensecretmanager.vault.ItemSummary

/**
 * Where the owner fills an identity's non-secret contact and address fields
 * into another app or page, after choosing "unlock to fill an identity" in it.
 * Government ID numbers (SSN, passport, license) are never autofilled.
 */
class IdentityFillActivity : ProtectedActivity() {
    private lateinit var form: IdentityForm

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setResult(RESULT_CANCELED)
        form = intent.extras?.let(IdentityForm::fromBundle) ?: return finish()
        val session = (application as VaultApp).session
        if (savedInstanceState == null) session.askAtOnceNext()
        val requester = Requester.of(this, form)
        val chosen = intent.getStringExtra(ITEM)
        if (chosen == null || requester == null) return show(session, requester, null)
        val background = window.decorView.background
        window.setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
        session.fillIdentityChosen(chosen) { identity ->
            if (identity != null) {
                finishWith(identity)
            } else {
                window.setBackgroundDrawable(background)
                show(session, requester, chosen)
            }
        }
    }

    private fun show(session: VaultSession, requester: Requester?, chosen: String?) {
        val biometric = BiometricUnlock(this)
        val prompts = FingerprintPrompts(this, biometric, session, requester?.said)
        setContent {
            OsmTheme {
                IdentityFillScreen(form, requester, chosen, session, biometric, prompts, onFill = ::finishWith, onCancel = ::finish)
            }
        }
    }

    private fun finishWith(identity: IdentityFill) {
        val values = form.values(identity)
        if (values.isEmpty()) return finish()
        val presentation = entry(this, getString(org.opensecretmanager.app.R.string.app_name))
        @Suppress("DEPRECATION")
        val dataset = Dataset.Builder(presentation).apply {
            values.forEach { (id, value) -> setValue(id, value) }
        }.build()
        setResult(RESULT_OK, Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, dataset))
        finish()
    }

    companion object {
        const val ITEM = "item"
    }
}

@OptIn(ExperimentalMaterial3Api::class, ExperimentalComposeUiApi::class)
@Composable
private fun IdentityFillScreen(
    form: IdentityForm,
    requester: Requester?,
    chosen: String?,
    session: VaultSession,
    biometric: BiometricUnlock,
    prompts: FingerprintPrompts,
    onFill: (IdentityFill) -> Unit,
    onCancel: () -> Unit,
) {
    val state by session.screenState()
    val snackbar = remember { SnackbarHostState() }
    LaunchedEffect(state.notice) {
        state.notice?.let {
            snackbar.showSnackbar(it)
            session.dismissNotice()
        }
    }
    var pending by remember { mutableStateOf(chosen) }
    LaunchedEffect(state.screen, pending) {
        val item = pending ?: return@LaunchedEffect
        if (state.screen != Screen.UNLOCKED || requester == null) return@LaunchedEffect
        pending = null
        session.fillIdentity(item, onFill)
    }
    Scaffold(
        modifier = Modifier.semantics { testTagsAsResourceId = true },
        topBar = {
            TopAppBar(
                title = { Text(tr("Fill an identity")) },
                actions = { TextButton(onClick = onCancel, modifier = Modifier.testTag("cancel")) { Text(tr("Cancel")) } },
            )
        },
        snackbarHost = { SnackbarHost(snackbar) },
    ) { padding ->
        Box(Modifier.padding(padding).fillMaxSize()) {
            when {
                requester == null -> Message(
                    tr("Nothing to fill"),
                    tr("Open Secret Manager cannot tell which app asks, so it fills nothing."),
                )
                state.screen == Screen.OPENING -> Message(tr("Opening…"))
                state.screen == Screen.LOCKED -> Column {
                    Asker(requester)
                    Unlock(state, session, biometric, prompts::unlock, prompts::keep)
                }
                state.screen == Screen.UNLOCKED -> Column {
                    Asker(requester)
                    IdentityAsks(form)
                    IdentityRows(state.items.filter { it.kind == ItemKind.IDENTITY && !it.conflict }.sortedBy { it.title.lowercase() }) {
                        session.fillIdentity(it.id, onFill)
                    }
                }
                state.screen == Screen.REMOVED -> Message(tr("This phone was removed from the vault"))
                state.screen == Screen.UNREADABLE -> Message(tr("The vault on this phone cannot be opened"), state.unreadable)
                else -> Message(tr("This phone has no vault yet"), tr("Join your vault in Open Secret Manager first."))
            }
            state.busy?.let { Busy(it) }
        }
    }
}

@Composable
private fun IdentityAsks(form: IdentityForm) {
    Text(
        tr(
            "This form asks for {fields}. Only contact and address fields are filled; government ID numbers are never autofilled.",
            "fields" to form.asks.joinToString(", ") { it.said },
        ),
        style = MaterialTheme.typography.bodyMedium,
        modifier = Modifier.padding(horizontal = 24.dp, vertical = 12.dp).testTag("identity-asks"),
    )
}

@Composable
private fun IdentityRows(identities: List<ItemSummary>, onChoose: (ItemSummary) -> Unit) {
    if (identities.isEmpty()) {
        Column(Modifier.padding(24.dp)) {
            Text(tr("No identity saved"), style = MaterialTheme.typography.titleMedium, modifier = Modifier.testTag("no-identities"))
            Text(tr("Add an identity in Open Secret Manager, or on your computer."), style = MaterialTheme.typography.bodyMedium)
        }
        return
    }
    LazyColumn(Modifier.padding(horizontal = 24.dp)) {
        items(identities, key = { it.id }) { identity ->
            Column(Modifier.fillMaxWidth().clickable { onChoose(identity) }.padding(vertical = 12.dp).testTag("fill:${identity.title}")) {
                Text(identity.title, style = MaterialTheme.typography.titleMedium)
                Text(tr("Identity"), style = MaterialTheme.typography.bodySmall)
            }
            HorizontalDivider()
        }
    }
}
