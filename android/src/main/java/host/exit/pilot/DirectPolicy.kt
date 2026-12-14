package host.exit.pilot

import java.util.Locale

// Android applies VPN exceptions to a UID. Packages sharing one UID cannot
// honestly be shown as independently routable.
internal data class InstalledApp(
    val id: String, val label: String, val system: Boolean, val uid: Int,
    val updated: Long, val publisher: String = ""
) {
    val sortKey = searchText(label)
    private val searchable = sortKey + "\n" + searchText(id) + "\n" + searchText(publisher) +
        "\n" + publisherAliases(id)

    fun matches(terms: List<String>) = terms.all { searchable.contains(it) }
}

internal fun searchText(s: String) = s.lowercase(Locale.ROOT).replace('ё', 'е')
internal fun searchTerms(query: String) = searchText(query).split(' ', '\t', '\n').filter { it.isNotBlank() }

// A publisher name is not a standard Android package field. Augment the
// locally available signer organization with offline search synonyms.
// These names never participate in authorization or routing decisions.
private fun publisherAliases(id: String): String = when {
    id.startsWith("com.google.") || id == "com.android.vending" || id == "com.android.chrome" ->
        "google llc гугл"
    id.startsWith("com.android.") || id == "android" -> "android open source project aosp андроид"
    id.startsWith("ru.yandex.") || id.startsWith("com.yandex.") ||
        id == "ru.beru.android" || id == "ru.foodfox.client" -> "яндекс yandex"
    id.startsWith("com.vk.") || id.startsWith("ru.vk.") || id == "com.vkontakte.android" ||
        id == "ru.oneme.app" || id == "ru.ok.android" -> "вконтакте вк vk mail.ru"
    id.startsWith("com.microsoft.") -> "microsoft corporation майкрософт"
    id.startsWith("com.xiaomi.") || id.startsWith("com.miui.") -> "xiaomi miui сяоми"
    id.startsWith("com.samsung.") -> "samsung electronics самсунг"
    id.startsWith("org.telegram.") -> "telegram fz llc телеграм"
    id.startsWith("com.qualcomm.") || id.startsWith("com.qti.") -> "qualcomm"
    id.startsWith("ru.sberbank") -> "сбер сбербанк sber sberbank"
    id.startsWith("ru.tinkoff.") || id == "com.idamob.tinkoff.android" -> "тинькофф т-банк tbank tinkoff"
    id.startsWith("ru.alfabank.") || id == "ru.alfadirect.app" -> "альфа-банк alfa bank"
    id.startsWith("ru.vtb") -> "втб vtb"
    id == "ru.rostel" || id.startsWith("ru.gosuslugi.") -> "минцифры госуслуги"
    id.startsWith("ru.ozon.") -> "озон ozon"
    id == "ru.dublgis.dgismobile" -> "2гис 2gis дубльгис"
    else -> ""
}

internal data class DirectPolicy(
    val automatic: Boolean = true,
    val manual: Set<String> = emptySet(),
    val disabled: Set<String> = emptySet()
) {
    fun direct(id: String): Boolean =
        id in manual || automatic && id in directDefaults && id !in disabled

    // An explicit choice survives uninstall, updates and master switch changes.
    fun select(ids: Set<String>, enabled: Boolean): DirectPolicy {
        val add = if (enabled) ids.filterNot { automatic && it in directDefaults }.toSet() else emptySet()
        return copy(
            manual = (manual - ids) + add,
            disabled = if (enabled) disabled - ids else disabled + ids.intersect(directDefaults)
        )
    }
}

internal fun directRoutes(groups: Map<Int, List<String>>, policy: DirectPolicy): Map<String, Int> {
    val chosen = linkedMapOf<String, Int>()
    groups.forEach { (uid, ids) ->
        if (ids.any(policy::direct)) ids.forEach { chosen[it] = uid }
    }
    return chosen
}

internal class AppIndex(val apps: List<InstalledApp>) {
    val groups = apps.groupBy({ it.uid }, { it.id })
    val byId = apps.associateBy { it.id }

    fun selection(policy: DirectPolicy) = directRoutes(groups, policy)

    fun visible(systemOnly: Boolean, query: String): List<InstalledApp> {
        val terms = searchTerms(query)
        return apps.filter { it.system == systemOnly && it.matches(terms) }
    }
}

internal class AppSelection(val index: AppIndex, val policy: DirectPolicy, active: DirectPolicy = policy) {
    val direct = index.selection(policy)
    // Keep an active tunnel on its original policy during a settings visit.
    // A package install still evaluates that policy against the NEW inventory.
    val routed = if (active == policy) direct else index.selection(active)
    val pending get() = direct != routed
    fun choose(id: String, enabled: Boolean): DirectPolicy {
        val app = index.byId[id] ?: return policy
        return policy.select(index.groups.getValue(app.uid).toSet(), enabled)
    }
}
