// SPDX-License-Identifier: MIT OR Apache-2.0
package dev.sorane.send.app

import dev.sorane.send.MikakiIntakeErrorReason
import dev.sorane.send.MikakiIntakeException
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class MikakiBrowserLauncherTest {
    private val txId = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

    @Test
    fun validatesMikakiApprovalUrlStrictly() {
        assertTrue(
            MikakiBrowserLauncher.validateApprovalUrl(
                "https://auth.mikaki.org/identity/passport/approve?tx=$txId",
            ),
        )
        for (bad in listOf(
            "",
            "http://auth.mikaki.org/identity/passport/approve?tx=$txId",
            "https://send.sorane.dev/identity/passport/approve?tx=$txId",
            "https://auth.mikaki.org:8443/identity/passport/approve?tx=$txId",
            "https://user@auth.mikaki.org/identity/passport/approve?tx=$txId",
            "https://auth.mikaki.org/identity/passport/approve?tx=$txId#frag",
            "https://auth.mikaki.org/identity/passport/approve?tx=$txId&extra=1",
            "https://auth.mikaki.org/identity/passport/approve?tx=short",
            "https://auth.mikaki.org/identity/approve?tx=$txId",
            "https://AUTH.MIKAKI.ORG/identity/passport/approve?tx=$txId",
        )) {
            assertFalse("expected false for $bad", MikakiBrowserLauncher.validateApprovalUrl(bad))
        }
    }

    @Test
    fun describeIntakeErrorNeverLeaksSecrets() {
        for (reason in MikakiIntakeErrorReason.entries) {
            val message = MikakiBrowserLauncher.describeIntakeError(MikakiIntakeException(reason, 422))
            assertTrue(message.isNotBlank())
            assertFalse(message.contains(txId))
        }
    }
}
