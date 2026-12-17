package host.exit.pilot

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class NetworkPolicyTest {
    @Test fun onlyFreshManualConnectionsMayWaitBeforeTakingOverRoutes() {
        for (sdk in 23..37) {
            assertEquals(sdk == 23 || sdk >= 29, NetworkPolicy.prepareBeforeRouting(true, sdk, false, false))
            assertFalse(NetworkPolicy.prepareBeforeRouting(false, sdk, false, false))
            assertFalse(NetworkPolicy.prepareBeforeRouting(true, sdk, true, false))
            assertFalse(NetworkPolicy.prepareBeforeRouting(true, sdk, false, true))
        }
    }

    @Test fun unconfirmedChecksAreCancellableAndDoNotRequestGuardedUpdateRecovery() {
        val pending = ViewState("checking", running = true, preparing = true)
        assertTrue(pending.seeking)
        assertFalse(pending.resumeAfterUpdate)
        assertFalse(pending.copy(phase = "offline").resumeAfterUpdate)
        assertFalse(ViewState("unreachable").resumeAfterUpdate)
        assertTrue(ViewState("online", running = true).resumeAfterUpdate)
        assertTrue(ViewState("waiting", running = true).resumeAfterUpdate)
        assertTrue(ViewState("offline", running = true).resumeAfterUpdate)
    }

    private fun wifi(validated: Boolean, selected: Boolean, trial: Boolean = false) =
        NetworkPolicy.rank(true, false, validated, true, selected, trial, false)

    private fun mobile(reserve: Boolean = false, trial: Boolean = false) =
        NetworkPolicy.rank(false, true, true, false, false, trial, reserve)

    @Test fun wifiValidationCanChangeDuringAnActiveTransfer() {
        assertTrue(wifi(false, false) < mobile())
        assertTrue(wifi(true, false) > mobile())
        assertTrue(wifi(false, true) > mobile())
        assertEquals(wifi(true, true), wifi(false, true))
    }

    @Test fun explicitTrialAndRequestedReserveRemainStronger() {
        assertTrue(mobile(reserve = true) > wifi(true, true))
        assertTrue(mobile(trial = true) > wifi(false, true))
        assertTrue(wifi(false, false, trial = true) > mobile(reserve = true))
    }

    @Test fun onlyARecentlyInterruptedTransferGetsTheShorterDelay() {
        assertEquals(650L, NetworkPolicy.delayMs(true, 4999L))
        assertEquals(1800L, NetworkPolicy.delayMs(false, 0L))
        assertEquals(1800L, NetworkPolicy.delayMs(true, 5000L))
        assertEquals(1800L, NetworkPolicy.delayMs(true, Long.MAX_VALUE))
    }

    @Test fun onlyAnAuthenticatedPendingEntryCanUseTheRemainingSetupTime() {
        assertEquals(0L, NetworkPolicy.entryWaitMs(-1L))
        assertEquals(0L, NetworkPolicy.entryWaitMs(0L))
        assertEquals(250L, NetworkPolicy.entryWaitMs(250L))
        assertEquals(350L, NetworkPolicy.entryWaitMs(Long.MAX_VALUE))
        assertEquals(1000L, NetworkPolicy.delayMs(true, 0L) + NetworkPolicy.entryWaitMs(1000L))
    }

    @Test fun switchingEntryOnLteKeepsTheOriginalWifiDeadline() {
        val firstMobile = 15465L
        val deadline = firstMobile + NetworkPolicy.FIRST_WIFI_REVIEW_MS
        assertEquals(30000L, NetworkPolicy.reviewDelayMs(firstMobile, deadline))
        // The direct route recovered 20,584 ms after the entry on the Pixel.
        assertEquals(9416L, NetworkPolicy.reviewDelayMs(36049L, deadline))
        assertEquals(0L, NetworkPolicy.reviewDelayMs(deadline + 1L, deadline))
        assertEquals(60000L, NetworkPolicy.reviewDelayMs(firstMobile, firstMobile + 300000L))
    }

    @Test fun aFailureJustBeforeCooldownExpiryStillGetsATimer() {
        val budget = ReserveBudget()
        budget.requested(1000L)
        // The second outage was 58,443 ms after requesting the first lease.
        // A 650 ms callback would fire early and silently abandon the retry.
        assertEquals(1557L, budget.delayMs(59443L, true, 39L))
        assertEquals(60000L, budget.delayMs(1000L, false, 0L))
        assertEquals(650L, budget.delayMs(61000L, true, 100L))
    }

    @Test fun aProvenReserveCanRecoverAgainAfterTheWifiReview() {
        val budget = ReserveBudget()
        budget.requested(1000L)
        budget.confirmed(1650L)
        assertEquals(30000L, budget.delayMs(1650L, true, 0L))
        budget.confirmed(25000L)
        assertEquals(650L, budget.delayMs(31650L, true, 0L))
        assertEquals(650L, budget.delayMs(59443L, true, 39L))
        budget.requested(60000L)
        assertEquals(59000L, budget.delayMs(61000L, true, 30L))
    }
}
