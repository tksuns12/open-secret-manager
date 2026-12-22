// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
package org.opensecretmanager.app

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import java.util.UUID
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.opensecretmanager.app.autofill.Form
import org.opensecretmanager.app.autofill.PendingSave

/**
 * Regression tests for Android temp-file hygiene and unconditional screen-off
 * secret clearing (issue #105).
 */
@RunWith(AndroidJUnit4::class)
class SessionHygieneTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context = instrumentation.targetContext
    private val session = (context.applicationContext as VaultApp).session

    @Before
    fun resetTestHooks() {
        StayUnlocked.millisForTests = null
        StayUnlocked.lockScreenForTests = null
        PendingSave.forgetForTests()
        SecretClipboard.clearNow(context)
    }

    @After
    fun restoreTestHooks() {
        StayUnlocked.millisForTests = null
        StayUnlocked.lockScreenForTests = null
        PendingSave.forgetForTests()
        SecretClipboard.clearNow(context)
    }

    @Test
    fun staleTempCleanupWipesBackupVerifyAndCxfTempsAndKeepsOtherFiles() {
        val dir = File(context.cacheDir, "stale-temp-test-${UUID.randomUUID()}")
        assertTrue(dir.mkdirs())
        try {
            val staleNames = listOf(
                "osm-backup-${UUID.randomUUID()}.osmbackup",
                "osm-verify-${UUID.randomUUID()}.osmbackup",
                "cxf-export-${UUID.randomUUID()}.json",
                "cxf-import-${UUID.randomUUID()}.json",
                "att-attach-${UUID.randomUUID()}.bin",
                "att-stage-${UUID.randomUUID()}.bin",
                "att-export-${UUID.randomUUID()}.bin",
            )
            val staleFiles = staleNames.map { name ->
                File(dir, name).apply { writeText("sensitive-$name") }
            }
            val unrelated = File(dir, "keep-other-cache-file.dat").apply { writeText("keep-me") }
            val subDir = File(dir, "osm-backup-dir").apply { assertTrue(mkdirs()) }

            VaultSession.cleanupStaleTempFiles(dir)

            staleFiles.forEach { file ->
                assertFalse("expected stale temp ${file.name} to be deleted", file.exists())
            }
            assertTrue("unrelated cache file should remain", unrelated.exists())
            assertEquals("keep-me", unrelated.readText())
            assertTrue("directories should not be deleted as stale temp files", subDir.isDirectory)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun screenOffClearsPendingSaveAndSecretClipboardEvenWhenStayUnlockedKeepsVaultOpen() {
        StayUnlocked.millisForTests = 60_000L
        StayUnlocked.lockScreenForTests = true
        assertTrue(StayUnlocked.throughScreenOff(context))

        val form = Form("org.example.app", null, null, null, null, null)
        val saveId = PendingSave.put(PendingSave.Save(form, "alice", "s3cr3t-password"), "Example")
        assertNotNull(PendingSave.waiting())

        instrumentation.runOnMainSync {
            SecretClipboard.copy(context, "Password", "copied-secret", secret = true)
        }
        assertTrue(SecretClipboard.hasTrackedSecretForTests())

        instrumentation.runOnMainSync {
            session.onScreenOff()
        }

        assertNull("PendingSave must be cleared on screen-off despite StayUnlocked", PendingSave.waiting())
        assertNull("PendingSave entry must not remain openable after screen-off", PendingSave.open(saveId))
        assertFalse(
            "SecretClipboard tracked secret must be cleared on screen-off despite StayUnlocked",
            SecretClipboard.hasTrackedSecretForTests(),
        )
    }
}
