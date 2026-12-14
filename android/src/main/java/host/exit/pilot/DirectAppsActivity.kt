package host.exit.pilot

import android.app.Activity
import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.drawable.GradientDrawable
import android.os.Build
import android.os.Bundle
import android.text.Editable
import android.text.InputType
import android.text.TextUtils
import android.text.TextWatcher
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.view.accessibility.AccessibilityNodeInfo
import android.view.inputmethod.EditorInfo
import android.view.inputmethod.InputMethodManager
import android.widget.BaseAdapter
import android.widget.Checkable
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.ImageButton
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ListView
import android.widget.Switch
import android.widget.TextView

class DirectAppsActivity : Activity() {
    private lateinit var actions: SettingsActions
    private lateinit var query: EditText
    private lateinit var preset: Option
    private lateinit var system: Option
    private lateinit var count: TextView
    private lateinit var description: TextView
    private lateinit var list: ListView
    private lateinit var empty: TextView
    private lateinit var adapter: Apps
    private var data: AppSelection? = null
    private var systemOnly = false
    private var firstVisible = 0
    private var firstTop = 0
    private val onApps: (AppSelection?) -> Unit = listener@{ selection ->
        if (selection == null) {
            empty.text = "Не удалось загрузить приложения. Нажмите, чтобы повторить."
            empty.setOnClickListener {
                empty.text = "Загружаем приложения…"
                catalog.checkForChanges()
            }
            return@listener
        }
        empty.setOnClickListener(null)
        empty.isClickable = false
        val old = data
        data = selection
        preset.isEnabled = true
        preset.isChecked = selection.policy.automatic
        val newList = old?.index !== selection.index
        refresh(newList || old?.policy?.automatic != selection.policy.automatic)
        if (old == null && firstVisible > 0) list.setSelectionFromTop(firstVisible, firstTop)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val state = savedInstanceState
        systemOnly = state?.getBoolean("system") ?: false
        firstVisible = state?.getInt("position") ?: 0
        firstTop = state?.getInt("offset") ?: 0
        val compact = resources.configuration.screenHeightDp < 540
        val sideBySide = compact && resources.configuration.screenWidthDp >= 540
        val root = FrameLayout(this).apply {
            background = GradientDrawable(GradientDrawable.Orientation.TOP_BOTTOM,
                intArrayOf(0xff103036.toInt(),0xff091f25.toInt()))
        }
        val pad = dp(if (compact) 18 else 20)
        val body = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(pad,dp(if (compact) 0 else 8),pad,0)
        }
        val w = minOf(resources.displayMetrics.widthPixels,dp(630))
        root.addView(body,FrameLayout.LayoutParams(w,-1,Gravity.CENTER_HORIZONTAL))
        val bar = FrameLayout(this)
        val back = iconButton(Glyph.BACK,"Назад").apply {
            background = tappable(shape(0x143ddbca,24,0x236cdac4),24)
            setOnClickListener { finish() }
        }
        bar.addView(back,FrameLayout.LayoutParams(dp(46),dp(46),Gravity.START or Gravity.CENTER_VERTICAL))
        bar.addView(label("Настройки",if (compact) 20f else 23f,bright,true).apply {
            gravity = Gravity.CENTER
            letterSpacing = -.025f
            setPadding(dp(48),0,dp(48),0)
        },FrameLayout.LayoutParams(-1,-1))
        body.addView(bar,LinearLayout.LayoutParams(-1,dp(if (compact) 52 else 62)))

        actions = SettingsActions(this)
        val controls = LinearLayout(this).apply {
            orientation = if (sideBySide) LinearLayout.HORIZONTAL else LinearLayout.VERTICAL
            gravity = Gravity.CENTER_VERTICAL
        }
        body.addView(controls,LinearLayout.LayoutParams(-1,-2).apply { topMargin = dp(if (compact) 2 else 9) })
        controls.addView(actions.battery(compact),if (sideBySide) LinearLayout.LayoutParams(0,-2,1.08f)
            else LinearLayout.LayoutParams(-1,-2))
        description = label("",14f,muted).apply { setLineSpacing(dp(2).toFloat(),1f) }
        if (!compact) controls.addView(description,LinearLayout.LayoutParams(-1,-2).apply {
            topMargin = dp(18); bottomMargin = dp(10)
        })
        preset = Option(this).apply {
            heading("Готовые исключения",if (compact) null else "Банки, карты, госуслуги и другие",
                if (compact) 14f else 16f)
            isEnabled = false
            background = tappable(shape(0x193fd4ac,18,0x2d76d6bc),18)
            setPadding(dp(15),dp(if (compact) 5 else 12),dp(13),dp(if (compact) 5 else 12))
            setOnClickListener { catalog.toggleAutomatic() }
        }
        controls.addView(preset,if (sideBySide) LinearLayout.LayoutParams(0,-2,1f).apply {
            marginStart = dp(10)
        } else LinearLayout.LayoutParams(-1,-2).apply { if (compact) topMargin = dp(4) })

        val searchBox = LinearLayout(this).apply {
            gravity = Gravity.CENTER_VERTICAL
            background = shape(0x16a8d7ce,18,0x3479b7a9)
            setPadding(dp(15),0,dp(3),0)
        }
        searchBox.addView(ImageView(this).apply {
            setImageDrawable(Symbol(Glyph.SEARCH,dp(21),muted))
            importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
        },LinearLayout.LayoutParams(dp(22),dp(22)))
        query = EditText(this).apply {
            background = null
            setSingleLine()
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            imeOptions = EditorInfo.IME_ACTION_SEARCH
            hint = "Название, разработчик или пакет"
            textSize = 14.5f
            setTextColor(bright)
            setHintTextColor(muted)
            setPadding(dp(10),0,0,0)
            typeface = Type.face(context,false)
            setText(state?.getString("query").orEmpty())
            setSelection(length())
            setOnFocusChangeListener { _, focused ->
                searchBox.background = shape(0x16a8d7ce,18, if (focused) 0x999de9c6.toInt() else 0x3479b7a9)
            }
            setOnEditorActionListener { _, code, _ ->
                if (code != EditorInfo.IME_ACTION_SEARCH) return@setOnEditorActionListener false
                getSystemService(InputMethodManager::class.java).hideSoftInputFromWindow(windowToken,0)
                true
            }
        }
        searchBox.addView(query,LinearLayout.LayoutParams(0,-1,1f))
        val clear = iconButton(Glyph.CLEAR,"Очистить поиск").apply {
            visibility = if (query.text.isEmpty()) View.GONE else View.VISIBLE
            setOnClickListener { query.text.clear(); query.requestFocus() }
        }
        searchBox.addView(clear,LinearLayout.LayoutParams(dp(43),dp(43)))
        body.addView(searchBox,LinearLayout.LayoutParams(-1,dp(if (compact) 48 else 52)).apply {
            topMargin = dp(if (compact) 6 else 12)
        })
        val filters = LinearLayout(this).apply {
            gravity = Gravity.CENTER_VERTICAL
        }
        count = label("Напрямую",14f,mint,true)
        filters.addView(count,LinearLayout.LayoutParams(0,-2,1f))
        system = Option(this).apply {
            heading("Системные",null,14f,stretch = false)
            isChecked = systemOnly
            setPadding(dp(10),0,dp(1),0)
            setOnClickListener {
                systemOnly = !systemOnly
                isChecked = systemOnly
                refresh(reorder = true)
                list.setSelection(0)
            }
        }
        filters.addView(system,LinearLayout.LayoutParams(-2,-2))
        body.addView(filters,LinearLayout.LayoutParams(-1,dp(if (compact) 48 else 54)))
        val area = FrameLayout(this)
        adapter = Apps()
        list = ListView(this).apply {
            divider = null
            dividerHeight = 0
            isVerticalScrollBarEnabled = false
            selector = shape(0x254de5c7,16,0x806cdac4.toInt())
            adapter = this@DirectAppsActivity.adapter
            setPadding(0,0,0,dp(12))
            clipToPadding = false
            setOnItemClickListener { _, _, position, _ ->
                val item = this@DirectAppsActivity.adapter.getItem(position)
                catalog.toggle(item.id)
            }
        }
        area.addView(list,FrameLayout.LayoutParams(-1,-1))
        empty = label("Загружаем приложения…",15f,muted).apply { gravity = Gravity.CENTER }
        area.addView(empty,FrameLayout.LayoutParams(-1,-1))
        list.emptyView = empty
        body.addView(area,LinearLayout.LayoutParams(-1,0,1f))
        val footer = actions.footer()
        body.addView(footer,LinearLayout.LayoutParams(-1,-2))
        query.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) = Unit
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) = Unit
            override fun afterTextChanged(s: Editable?) {
                clear.visibility = if (s.isNullOrEmpty()) View.GONE else View.VISIBLE
                refresh(reorder = true)
                list.setSelection(0)
            }
        })
        prepare(root) { visible ->
            val show = if (visible) View.GONE else View.VISIBLE
            controls.visibility = show
            if (compact) {
                bar.visibility = show
                footer.visibility = show
            }
        }
    }

    private fun iconButton(kind: Glyph, name: String) = ImageButton(this).apply {
        contentDescription = name
        setImageDrawable(Symbol(kind,dp(23),bright))
        setPadding(0,0,0,0)
        background = tappable(shape(Color.TRANSPARENT,24),24)
        focusRing(24)
    }

    private fun refresh(reorder: Boolean) {
        val selection = data ?: return
        if (reorder) {
            val matches = selection.index.visible(systemOnly,query.text.toString())
            // Keep the row under the user's finger in place while editing.
            adapter.items = matches.filter { it.id in selection.direct } + matches.filter { it.id !in selection.direct }
        }
        val chosen = adapter.items.count { it.id in selection.direct }
        count.text = getString(R.string.direct_count, chosen, adapter.items.size)
        description.text = if (selection.pending) "Изменения применятся при выходе из настроек."
            else "Выбранные приложения работают напрямую."
        empty.text = when {
            query.text.isNotBlank() -> "Ничего не найдено"
            systemOnly -> "Нет системных приложений"
            else -> "Нет установленных приложений"
        }
        adapter.notifyDataSetChanged()
    }

    override fun onStart() {
        super.onStart()
        if (Session.state.running) catalog.beginEditing()
        catalog.observe(onApps)
    }

    override fun onResume() {
        super.onResume()
        actions.refreshBattery()
    }

    override fun onStop() {
        catalog.remove(onApps)
        if (!isChangingConfigurations) catalog.finishEditing()
        super.onStop()
    }

    override fun onSaveInstanceState(outState: Bundle) {
        outState.putString("query",query.text.toString())
        outState.putBoolean("system",systemOnly)
        outState.putInt("position",list.firstVisiblePosition)
        outState.putInt("offset",list.getChildAt(0)?.top ?: 0)
        super.onSaveInstanceState(outState)
    }

    private inner class Apps : BaseAdapter() {
        var items = emptyList<InstalledApp>()
        override fun getCount() = items.size
        override fun getItem(position: Int) = items[position]
        override fun getItemId(position: Int) = position.toLong()
        override fun getView(position: Int, convertView: View?, parent: ViewGroup): View {
            val row = convertView as? Row ?: Row()
            row.bind(items[position],checkNotNull(data))
            return row
        }
    }

    private inner class Row : Option(this@DirectAppsActivity) {
        private val icon = ImageView(context)
        private val title = label("",16f,bright,true)
        private val pkg = label("",12.5f,muted)
        init {
            val texts = LinearLayout(context).apply {
                orientation = VERTICAL
                for (line in listOf(title,pkg)) {
                    line.isSingleLine = true
                    line.ellipsize = TextUtils.TruncateAt.END
                }
                addView(title,LayoutParams(-1,-2))
                addView(pkg,LayoutParams(-1,-2).apply { topMargin = dp(3) })
            }
            icon.importantForAccessibility = IMPORTANT_FOR_ACCESSIBILITY_NO
            addView(icon,0,LayoutParams(dp(42),dp(42)))
            addView(texts,1,LayoutParams(0,-2,1f).apply {
                marginStart = dp(13); marginEnd = dp(10)
            })
            setPadding(dp(5),dp(11),dp(2),dp(11))
            minimumHeight = dp(70)
            isFocusable = false
            isClickable = false
        }

        fun bind(item: InstalledApp, selection: AppSelection) {
            title.text = item.label
            val linked = selection.index.groups.getValue(item.uid).size
            pkg.text = if (linked > 1) "Общий доступ · " + linked + " прилож. · " + item.id else item.id
            isChecked = item.id in selection.direct
            contentDescription = item.label + ", " + pkg.text
            catalog.icons.bind(icon,item)
        }
    }
}

private open class Option(c: Context) : LinearLayout(c), Checkable {
    private val indicator = Toggle(c)
    init {
        gravity = Gravity.CENTER_VERTICAL
        minimumHeight = context.dp(48)
        isFocusable = true
        isClickable = true
        descendantFocusability = FOCUS_BLOCK_DESCENDANTS
        addView(indicator,LayoutParams(context.dp(42),context.dp(26)))
        background = context.tappable(context.shape(Color.TRANSPARENT,16),16)
        focusRing(16)
    }

    fun heading(name: String, description: String?, size: Float = 16f, stretch: Boolean = true) {
        val words = LinearLayout(context).apply {
            orientation = VERTICAL
            addView(context.label(name,size,bright,true))
            if (description != null) addView(context.label(description,12.5f,muted),
                LayoutParams(-1,-2).apply { topMargin=context.dp(4) })
        }
        contentDescription = name
        addView(words,0,LayoutParams(if (stretch) 0 else -2,-2,
            if (stretch) 1f else 0f).apply { marginEnd = context.dp(10) })
    }

    override fun isChecked() = indicator.on
    override fun setChecked(checked: Boolean) {
        if (indicator.on != checked) {
            indicator.on = checked
            indicator.invalidate()
            refreshDrawableState()
        }
    }
    override fun toggle() = setChecked(!isChecked)
    override fun onInitializeAccessibilityNodeInfo(info: AccessibilityNodeInfo) {
        super.onInitializeAccessibilityNodeInfo(info)
        info.className = Switch::class.java.name
        info.isCheckable = true
        if (Build.VERSION.SDK_INT >= 36) {
            info.setChecked(if (isChecked) AccessibilityNodeInfo.CHECKED_STATE_TRUE
                else AccessibilityNodeInfo.CHECKED_STATE_FALSE)
        } else {
            @Suppress("DEPRECATION")
            info.isChecked = isChecked
        }
        info.isClickable = true
    }
}

private class Toggle(c: Context) : View(c) {
    var on = false
    private val brush = Paint(Paint.ANTI_ALIAS_FLAG)
    override fun onDraw(canvas: Canvas) {
        val r = height*.46f
        val middle = height*.5f
        brush.color = if (on) mint else 0xff38565b.toInt()
        canvas.drawRoundRect(0f,middle-r,width.toFloat(),middle+r,r,r,brush)
        brush.color = if (on) ink else 0xffc7d9d8.toInt()
        canvas.drawCircle(if (on) width-r else r,middle,r*.74f,brush)
    }
}
