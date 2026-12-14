package host.exit.pilot

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.MessageDigest
import java.util.Locale

class DirectPolicyTest {
    private val max = InstalledApp("ru.oneme.app","MAX",false,10112,1)
    private val maps = InstalledApp("ru.yandex.yandexmaps","Яндекс Карты",false,10234,1)
    private val bank = InstalledApp("ru.sberbankmobile","СберБанк",false,10191,1)
    private val ordinary = InstalledApp("org.example.client","Ёлки",false,10777,1,"Example Labs")
    private val service = InstalledApp("com.android.phone","Телефон",true,1001,1)
    private val index = AppIndex(listOf(max,maps,bank,ordinary,service))

    @Test fun exactNovaUnion() {
        val raw = directDefaults.sorted().joinToString("\n").toByteArray()
        val sha = MessageDigest.getInstance("SHA-256").digest(raw).joinToString("") { "%02x".format(it) }
        assertEquals(132,directDefaults.size)
        assertEquals("a771d083df8ec925cbfa5afdd15962e31819711c6f7a0494480c214cb70903e0",sha)
        val policy = DirectPolicy()
        for (id in listOf("ru.oneme.app","ru.rostel","com.dartit.RTcabinet","ru.fns.lkfl","ru.ozon.app.android")) {
            assertTrue(id,policy.direct(id))
        }
        for (id in listOf("com.yandex.browser","ru.yandex.superapp","ru.yandex.searchplugin",
                "com.yandex.searchapp","ru.oneme.app.copy","RU.ONEME.APP","ru.unlisted")) {
            assertFalse(id,policy.direct(id))
        }
    }

    @Test fun newInstallAndUidChange() {
        val policy = DirectPolicy()
        val before = AppIndex(listOf(ordinary))
        assertTrue(before.selection(policy).isEmpty())
        val after = AppIndex(listOf(ordinary,max))
        assertEquals(mapOf(max.id to max.uid),after.selection(policy))
        val next = AppIndex(listOf(ordinary,max.copy(uid=10600)))
        assertEquals(mapOf(max.id to 10600),next.selection(policy))
        assertEquals(after.selection(policy),AppIndex(listOf(max.copy(updated=2))).selection(policy))
    }

    @Test fun routingDoesNotDependOnLoadingLabelsFirst() {
        val policy = DirectPolicy(manual = setOf(service.id), disabled = setOf(bank.id))
        val installed = (index.apps + ordinary.copy(id = "org.example.linked", uid = max.uid)).reversed()
        val early = directRoutes(installed.groupBy({ it.uid }, { it.id }), policy)
        val final = AppIndex(installed.sortedBy { it.label }).selection(policy)
        assertEquals(final, early)
        assertTrue("org.example.linked" in early)
        assertFalse(bank.id in early)
    }

    @Test fun explicitDecisionSurvivesReinstallAndPresetChanges() {
        val remove = AppSelection(index,DirectPolicy()).choose(max.id,false)
        val manual = AppSelection(index,remove).choose(ordinary.id,true)
        assertEquals(setOf(maps.id,bank.id,ordinary.id),index.selection(manual).keys)
        assertEquals(setOf(ordinary.id),index.selection(manual.copy(automatic=false)).keys)
        val reinstalled = AppIndex(listOf(max.copy(uid=10500),ordinary.copy(uid=10501)))
        assertEquals(mapOf(ordinary.id to 10501),reinstalled.selection(manual))
        assertTrue(AppSelection(index,manual).choose(max.id,true).direct(max.id))
        assertFalse(AppSelection(index,manual).choose(ordinary.id,false).direct(ordinary.id))
    }

    @Test fun pickADefaultWhilePresetDisabled() {
        val off = DirectPolicy(automatic=false)
        val manual = AppSelection(index,off).choose(max.id,true)
        assertEquals(setOf(max.id),index.selection(manual).keys)
        assertTrue(manual.copy(automatic=true).direct(max.id))
        assertFalse(AppSelection(index,manual).choose(max.id,false).copy(automatic=true).direct(max.id))
    }

    @Test fun batchEditsWithoutDelayingAutomaticInstalls() {
        val active = DirectPolicy()
        val start = AppIndex(listOf(ordinary, bank))
        val changed = AppSelection(start, active).choose(ordinary.id, true)
        val editing = AppSelection(start, changed, active)
        assertTrue(editing.pending)
        assertEquals(setOf(bank.id), editing.routed.keys)
        assertEquals(setOf(bank.id, ordinary.id), editing.direct.keys)
        val installed = AppSelection(AppIndex(start.apps + max), changed, active)
        assertEquals(setOf(bank.id, max.id), installed.routed.keys)
        assertEquals(setOf(ordinary.id, bank.id, max.id), installed.direct.keys)
        assertFalse(AppSelection(installed.index, installed.choose(ordinary.id, false), active).pending)
        val done = AppSelection(installed.index, installed.policy)
        assertFalse(done.pending)
        assertEquals(installed.direct, done.routed)
    }

    @Test fun sharedUidRowsMoveTogether() {
        val sibling = ordinary.copy(uid=max.uid)
        val linked = AppIndex(listOf(max,sibling))
        val initial = AppSelection(linked,DirectPolicy())
        assertEquals(setOf(max.id,sibling.id),initial.direct.keys)
        val none = AppSelection(linked,initial.choose(sibling.id,false))
        assertTrue(none.direct.isEmpty())
        assertEquals(initial.direct,linked.selection(none.choose(max.id,true)))
    }

    @Test fun searchIsLocalAndIndependentOfDisplayLocale() {
        val previous = Locale.getDefault()
        try {
            Locale.setDefault(Locale.forLanguageTag("tr-TR"))
            assertEquals(listOf(max),index.visible(false," RU.ONEME.APP "))
            assertEquals(listOf(maps),index.visible(false,"YANDEX  кАРТЫ"))
            assertEquals(listOf(bank),index.visible(false,"СБЕРБАНК"))
            assertEquals(listOf(ordinary),index.visible(false,"елКИ"))
            assertEquals(listOf(ordinary),index.visible(false,"EXAMPLE LABS"))
            assertEquals(listOf(ordinary),index.visible(false,"org.EXAMPLE.CLIENT"))
            assertTrue(index.visible(false,"ТЕЛЕФОН").isEmpty())
            assertEquals(listOf(service),index.visible(true,"аНдРоИд"))
            assertEquals(4,index.visible(false,"").size)
            assertEquals(1,index.visible(true,"").size)
        } finally { Locale.setDefault(previous) }
    }
}
