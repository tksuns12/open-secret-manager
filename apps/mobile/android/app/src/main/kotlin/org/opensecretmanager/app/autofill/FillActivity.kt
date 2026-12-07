package org.opensecretmanager.app.autofill

import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.drawable.ColorDrawable
import android.net.Uri
import android.os.Bundle
import android.service.autofill.Dataset
import android.view.WindowManager
import android.view.autofill.AutofillManager
import android.view.autofill.AutofillValue
import android.widget.Toast
import org.opensecretmanager.app.OsmTheme
import androidx.activity.compose.setContent
import androidx.compose.foundation.clickable
import androidx.compose.foundation.isSystemInDarkTheme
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
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.ExperimentalComposeUiApi
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.testTagsAsResourceId
import androidx.compose.ui.unit.dp
import org.opensecretmanager.app.BiometricUnlock
import org.opensecretmanager.app.tr
import org.opensecretmanager.app.Busy
import org.opensecretmanager.app.FingerprintPrompts
import org.opensecretmanager.app.Message
import org.opensecretmanager.app.ProtectedActivity
import org.opensecretmanager.app.Screen
import org.opensecretmanager.app.Unlock
import org.opensecretmanager.app.VaultApp
import org.opensecretmanager.app.VaultSession
import org.opensecretmanager.app.screenState
import org.opensecretmanager.vault.Asks
import org.opensecretmanager.vault.FillCredentials
import org.opensecretmanager.vault.ItemSummary
import org.opensecretmanager.vault.Offer

/**
 * Where the owner fills a login into another app or a page, after choosing
 * "unlock to fill" in it: unlock, see who asks, choose the login. What each
 * is offered and filled is the vault's to decide: a page of a trusted
 * browser is offered the logins saved for its origin and nothing else; an
 * app is offered the logins the owner chose for it before, is suggested
 * those saved for a site that names it as its app ([LinkedSites]), or the
 * owner chooses one, warned. A form that asks for a one-time code is offered
 * only logins that have one, and gets the login's current code; a form with
 * a password field and a code field gets both. A login the owner chose in
 * the system's list while the vault was unlocked ([ITEM]) is filled without
 * this screen showing, or once unlocked if the vault locked meanwhile. Once
 * this screen goes, the vault locks as when the app is left. A page of an
 * app that told of the username alone, or the password alone, gets the
 * other through [OtherFieldService], if the owner turned it on.
 */
class FillActivity : ProtectedActivity() {
    private lateinit var form: Form
    private var requester: Requester? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setResult(RESULT_CANCELED)
        form = intent.extras?.let(Form::fromBundle) ?: return finish()
        val session = (application as VaultApp).session
        if (savedInstanceState == null) session.askAtOnceNext()
        val requester = Requester.of(this, form)
        this.requester = requester
        // Chosen in the list: filled only if the vault would offer it here.
        val chosen = intent.getStringExtra(ITEM)?.takeIf { requester != null }
        if (requester == null || chosen == null) return show(session, requester, null)
        // Nothing drawn while it fills: the app that asked stays in sight.
        val background = window.decorView.background
        window.setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
        session.fillListed(requester.asked(), chosen, form.asks) { filled ->
            if (filled != null) {
                finishWith(filled.credentials, filled.oneTimeCode)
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
                FillScreen(
                    requester = requester,
                    asks = form.asks,
                    chosen = chosen,
                    session = session,
                    biometric = biometric,
                    prompts = prompts,
                    onFill = ::finishWith,
                    onCancel = ::finish,
                )
            }
        }
    }

    /** Hands what was chosen to the form that asked, which fills it at once. */
    private fun finishWith(credentials: FillCredentials?, code: String?) {
        val values = buildList {
            credentials?.let { login ->
                // An empty username leaves what the owner typed there alone.
                form.username?.takeIf { login.username.isNotEmpty() }?.let { add(it to login.username) }
                form.password?.let { add(it to login.password) }
            }
            code?.let { value -> form.oneTimeCode?.let { add(it to value) } }
        }
        // A login with no username, for a field that asks for the username
        // alone: nothing to fill — and do not arm OtherFieldService either.
        if (values.isEmpty()) return finish()
        credentials?.let(::fillOther)
        val presentation = entry(this, getString(org.opensecretmanager.app.R.string.app_name), credentials?.username)
        @Suppress("DEPRECATION")
        val dataset = Dataset.Builder(presentation).apply {
            values.forEach { (id, value) -> setValue(id, AutofillValue.forText(value)) }
        }.build()
        setResult(RESULT_OK, Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, dataset))
        finish()
    }

    /**
     * A page of an app that told of a login's username alone, or its
     * password alone, as a page whose fields are each in a form of their own
     * does: the other goes into the page's other field once the system has
     * filled this one. Not a browser's page, trusted or not, whose next page
     * can be another site's before the other field is filled.
     */
    private fun fillOther(login: FillCredentials) {
        val app = requester as? Requester.App ?: return
        if (!form.page || form.oneTimeCode != null || opensAnyAddress(form.packageName)) return
        // Only fill over HTTPS web pages with an identified domain, and only
        // inject the password when a non-empty username was filled into the
        // companion field so OtherFieldService can verify it.
        if (app.claimedDomain == null || !form.webScheme.equals("https", ignoreCase = true)) return
        when {
            form.username != null && form.password == null && login.username.isNotEmpty() && login.password.isNotEmpty() ->
                OtherFieldService.fillAfter(form.packageName, password = true, value = login.password, filled = login.username)
            form.password != null && form.username == null && login.username.isNotEmpty() ->
                OtherFieldService.fillAfter(form.packageName, password = false, value = login.username, filled = login.password)
        }
    }

    /** Whether the app opens a link to any site, as a browser does. */
    private fun opensAnyAddress(packageName: String): Boolean {
        val link = Intent(Intent.ACTION_VIEW, Uri.parse("https://example.invalid/"))
            .addCategory(Intent.CATEGORY_BROWSABLE)
            .setPackage(packageName)
        return packageManager.queryIntentActivities(link, PackageManager.MATCH_ALL).isNotEmpty()
    }

    companion object {
        /** The extra naming the login the owner chose in the system's list. */
        const val ITEM = "item"
    }
}

@OptIn(ExperimentalMaterial3Api::class, ExperimentalComposeUiApi::class)
@Composable
private fun FillScreen(
    requester: Requester?,
    asks: Asks,
    chosen: String?,
    session: VaultSession,
    biometric: BiometricUnlock,
    prompts: FingerprintPrompts,
    onFill: (FillCredentials?, String?) -> Unit,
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
    // A login chosen in the system's list, the vault locked meanwhile:
    // filled once it is unlocked, or tried once more, with what went wrong
    // shown, if it was unlocked.
    var pending by remember { mutableStateOf(chosen) }
    LaunchedEffect(state.screen, pending) {
        val item = pending ?: return@LaunchedEffect
        if (state.screen != Screen.UNLOCKED || requester == null) return@LaunchedEffect
        pending = null
        session.fill(requester.asked(), item, asks, chosenNow = false) { filled -> onFill(filled.credentials, filled.oneTimeCode) }
    }
    // Fills what the form asks for from a login; one the owner chose for an
    // app here, of its suggestions or of every login, the vault remembers
    // for it, and the owner is told so, as nothing asks to save a login
    // that was filled.
    val context = LocalContext.current
    val codeOnly = asks == Asks.ONE_TIME_CODE
    val fill: (ItemSummary, Boolean) -> Unit = { item, chosenNow ->
        val asked = requester?.asked()
        if (asked != null) {
            session.fill(asked, item.id, asks, chosenNow) { filled ->
                if (chosenNow && requester is Requester.App) {
                    Toast.makeText(context.applicationContext, "${item.title} is offered in ${requester.label} from now on", Toast.LENGTH_LONG).show()
                }
                onFill(filled.credentials, filled.oneTimeCode)
            }
        }
    }
    Scaffold(
        // Tags as resource ids: the tests drive this screen from outside the
        // app, as the system shows it over another one.
        modifier = Modifier.semantics { testTagsAsResourceId = true },
        topBar = {
            TopAppBar(
                title = { Text(if (codeOnly) tr("Fill a one-time code") else tr("Fill a login")) },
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
                    when (requester) {
                        is Requester.Web -> WebLogins(requester, asks, session) { fill(it, false) }
                        is Requester.App -> AppLoginsList(requester, state.items, asks, session, fill)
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

/** Who the login would go to, as the owner should check it. */
@Composable
internal fun Asker(requester: Requester) {
    Column(Modifier.fillMaxWidth().padding(horizontal = 24.dp, vertical = 12.dp)) {
        when (requester) {
            is Requester.Web -> {
                Text(
                    tr("For {target}", "target" to requester.origin.removePrefix("https://")),
                    style = MaterialTheme.typography.titleMedium,
                    modifier = Modifier.testTag("asker"),
                )
                Text(tr("A page in {browser}", "browser" to requester.browserLabel), style = MaterialTheme.typography.bodySmall)
            }
            is Requester.App -> {
                Text(tr("For the app {app}", "app" to requester.label), style = MaterialTheme.typography.titleMedium, modifier = Modifier.testTag("asker"))
                Text(requester.packageName, style = MaterialTheme.typography.bodySmall)
                requester.claimedDomain?.let {
                    Text(
                        tr("It says it shows {domain}, but it is not a browser Open Secret Manager trusts to say so.", "domain" to it),
                        style = MaterialTheme.typography.bodySmall,
                        modifier = Modifier.testTag("claimed"),
                    )
                }
            }
        }
    }
    HorizontalDivider()
}

@Composable
private fun WebLogins(requester: Requester.Web, asks: Asks, session: VaultSession, onChoose: (ItemSummary) -> Unit) {
    var logins by remember(requester) { mutableStateOf<List<ItemSummary>?>(null) }
    LaunchedEffect(requester) {
        session.offering(requester.asked(), asks) { logins = it.logins }
    }
    val shown = logins ?: return
    if (shown.isEmpty()) {
        Column(Modifier.padding(24.dp)) {
            Text(
                if (asks == Asks.ONE_TIME_CODE) tr("No login with a one-time code for this site") else tr("No login for this site"),
                style = MaterialTheme.typography.titleMedium,
                modifier = Modifier.testTag("no-logins"),
            )
            Text(
                tr(
                    "A login is offered only on the site it was saved for: over https, on the same host and port. " +
                        "Browsers on Android do not say which port a page uses, so a login saved for an unusual port is not offered here.",
                ),
                style = MaterialTheme.typography.bodyMedium,
            )
        }
        return
    }
    LoginRows(shown, onChoose = onChoose)
}

@Composable
private fun AppLoginsList(
    requester: Requester.App,
    items: List<ItemSummary>,
    asks: Asks,
    session: VaultSession,
    fill: (ItemSummary, Boolean) -> Unit,
) {
    val context = LocalContext.current
    val asked = remember(requester) { requester.asked(requester.linkedFor(LinkedSites.of(context, requester.packageName))) }
    // Read again as the vault's items change.
    var offer by remember(requester) { mutableStateOf<Offer?>(null) }
    LaunchedEffect(items, asks) { session.offering(asked, asks) { offer = it } }
    var all by remember(requester) { mutableStateOf<List<ItemSummary>?>(null) }
    LaunchedEffect(items, asks) { session.loginsToChoose(asks) { all = it } }
    val offered = offer ?: return
    val remembered = offered.logins
    // Saved for a site that says this app is its own: suggested, and the
    // app's once the owner chooses one.
    val linked = offered.suggested
    var choosing by remember(requester) { mutableStateOf(false) }
    if (!choosing) {
        Column {
            LoginRows(remembered, Modifier.weight(1f, fill = false)) { item -> fill(item, false) }
            if (linked.isNotEmpty()) {
                Column(Modifier.fillMaxWidth().padding(horizontal = 24.dp, vertical = 12.dp)) {
                    Text(
                        tr("For a site that names {app} as its app", "app" to requester.label),
                        style = MaterialTheme.typography.titleSmall,
                        modifier = Modifier.testTag("linked"),
                    )
                    Text(
                        tr("Android checked with the site that this app is its own. A login you choose here is offered in this app from now on."),
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
                LoginRows(linked, Modifier.weight(1f, fill = false)) { item -> fill(item, true) }
            }
            TextButton(
                onClick = { choosing = true },
                modifier = Modifier.padding(horizontal = 12.dp).testTag("choose-another"),
            ) { Text(if (remembered.isEmpty() && linked.isEmpty()) tr("Choose a login for this app…") else tr("Choose another login…")) }
        }
        return
    }
    var query by remember(requester) { mutableStateOf("") }
    val shown = all.orEmpty().filter {
        query.isBlank() || it.title.contains(query, ignoreCase = true) || it.username.contains(query, ignoreCase = true) ||
            it.url.contains(query, ignoreCase = true)
    }
    Column {
        Text(
            tr(
                "An app cannot be checked against a login's address. Choose only a login meant for {app}: it is offered to this app again, and to no other.",
                "app" to requester.label,
            ),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.error,
            modifier = Modifier.padding(horizontal = 24.dp, vertical = 12.dp).testTag("warning"),
        )
        OutlinedTextField(
            value = query,
            onValueChange = { query = it },
            label = { Text(tr("Search")) },
            singleLine = true,
            modifier = Modifier.fillMaxWidth().padding(horizontal = 24.dp).testTag("fill-search"),
        )
        LoginRows(shown) { item -> fill(item, true) }
    }
}

@Composable
private fun LoginRows(logins: List<ItemSummary>, modifier: Modifier = Modifier, onChoose: (ItemSummary) -> Unit) {
    LazyColumn(modifier.padding(horizontal = 24.dp)) {
        items(logins, key = { it.id }) { item ->
            Column(Modifier.fillMaxWidth().clickable { onChoose(item) }.padding(vertical = 12.dp).testTag("fill:${item.title}")) {
                Text(item.title, style = MaterialTheme.typography.titleMedium)
                if (item.username.isNotEmpty()) Text(item.username, style = MaterialTheme.typography.bodySmall)
            }
            HorizontalDivider()
        }
    }
}
