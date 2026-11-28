package com.claire.guard.process

import android.content.Context
import android.graphics.Color
import android.graphics.PixelFormat
import android.graphics.drawable.ColorDrawable
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.view.Gravity
import android.view.LayoutInflater
import android.view.MotionEvent
import android.view.View
import android.view.WindowManager
import android.widget.CheckBox
import android.widget.LinearLayout
import android.widget.PopupWindow
import android.widget.TextView
import android.widget.Toast
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.claire.guard.Prefs
import com.claire.guard.R
import java.util.concurrent.Executors

/**
 * 进程管理悬浮窗控制器：负责窗口生命周期、拖动、Tab、底部选项与右键菜单。
 * 复用项目现有 WindowManager + TYPE_APPLICATION_OVERLAY 方案，不引入新的悬浮窗框架。
 */
class ProcessManagerWindowController private constructor(private val context: Context) {

    companion object {
        private var instance: ProcessManagerWindowController? = null

        fun isShowing(): Boolean = instance?.root != null

        /** 打开/关闭悬浮窗（主界面按钮调用）。 */
        fun toggle(context: Context): Boolean {
            val c = context.applicationContext
            if (instance?.root != null) {
                instance?.dismiss()
                return false
            }
            val controller = instance ?: ProcessManagerWindowController(c).also { instance = it }
            return controller.show()
        }
    }

    private val appContext = context.applicationContext
    private val wm = appContext.getSystemService(Context.WINDOW_SERVICE) as WindowManager
    private val main = Handler(Looper.getMainLooper())
    private val io = Executors.newSingleThreadExecutor { r ->
        Thread(r, "process-manager-load").apply { isDaemon = true }
    }
    private val repo = AppProcessRepository(appContext)
    private val actionController = ProcessActionController(appContext, object : ProcessActionController.Callback {
        override fun onStart(action: ProcessAction, item: AppProcessItem) {
            toast("正在执行：" + actionName(action) + " · " + item.label)
        }

        override fun onResult(action: ProcessAction, item: AppProcessItem, result: ActionResult) {
            toast(result.text)
            if (autoRefresh) reload(keepScroll = true)
        }
    })

    private var root: View? = null
    private var lp: WindowManager.LayoutParams? = null

    private lateinit var recycler: RecyclerView
    private lateinit var adapter: AppProcessAdapter
    private lateinit var hint: TextView
    private lateinit var channel: TextView
    private lateinit var tabFg: TextView
    private lateinit var tabBg: TextView
    private lateinit var cbSystem: CheckBox
    private lateinit var cbRefresh: CheckBox
    private lateinit var cbHidden: CheckBox

    private var foregroundTab = true
    private var showSystem = false
    private var autoRefresh = true
    private var hiddenMode = false
    private var loading = false
    private var popup: PopupWindow? = null

    /** 打开悬浮窗；未授权悬浮窗时给出提示并返回 false。 */
    fun show(): Boolean {
        if (root != null) return true
        if (!Settings.canDrawOverlays(appContext)) {
            toast("请先在权限中心授予「悬浮窗权限」")
            return false
        }
        return try {
            val view = LayoutInflater.from(appContext)
                .inflate(R.layout.view_process_manager, null, false)
            bindViews(view)

            val params = WindowManager.LayoutParams(
                dp(320),
                dp(520),
                WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY,
                WindowManager.LayoutParams.FLAG_NOT_TOUCH_MODAL,
                PixelFormat.TRANSLUCENT
            ).apply {
                gravity = Gravity.TOP or Gravity.START
                x = dp(20)
                y = dp(120)
            }
            wm.addView(view, params)
            root = view
            lp = params
            setupDrag(view)
            updateChannelStatus()
            reload(keepScroll = false)
            Prefs.addLog(appContext, "进程管理：悬浮窗已打开")
            true
        } catch (e: Throwable) {
            Prefs.addLog(appContext, "进程管理：悬浮窗打开失败（" + e.javaClass.simpleName + "）")
            toast("悬浮窗打开失败：" + e.javaClass.simpleName)
            false
        }
    }

    fun dismiss() {
        popup?.dismiss()
        popup = null
        val v = root ?: return
        try {
            wm.removeView(v)
        } catch (e: Throwable) {
        }
        root = null
        lp = null
        Prefs.addLog(appContext, "进程管理：悬浮窗已关闭")
    }

    private fun bindViews(view: View) {
        recycler = view.findViewById(R.id.pm_recycler)
        hint = view.findViewById(R.id.pm_hint)
        channel = view.findViewById(R.id.pm_channel)
        tabFg = view.findViewById(R.id.pm_tab_fg)
        tabBg = view.findViewById(R.id.pm_tab_bg)
        cbSystem = view.findViewById(R.id.pm_cb_system)
        cbRefresh = view.findViewById(R.id.pm_cb_refresh)
        cbHidden = view.findViewById(R.id.pm_cb_hidden)

        adapter = AppProcessAdapter { anchor, item -> showPopup(anchor, item) }
        recycler.layoutManager = LinearLayoutManager(appContext)
        recycler.adapter = adapter

        view.findViewById<View>(R.id.pm_close).setOnClickListener { dismiss() }

        tabFg.setOnClickListener { switchTab(true) }
        tabBg.setOnClickListener { switchTab(false) }

        cbSystem.setOnCheckedChangeListener { _, checked ->
            showSystem = checked
            reload(keepScroll = false)
        }
        cbRefresh.setOnCheckedChangeListener { _, checked -> autoRefresh = checked }
        cbHidden.setOnCheckedChangeListener { _, checked ->
            hiddenMode = checked
            toast(
                if (checked) "已开启隐藏模式：全部动作改走 Binder，不使用 shell 命令"
                else "已切回普通模式"
            )
        }

        // 通道状态行：点一下直接去权限中心启动/授权
        channel.setOnClickListener {
            try {
                appContext.startActivity(
                    android.content.Intent(appContext, com.claire.guard.PermissionCenterActivity::class.java)
                        .addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK)
                )
            } catch (e: Throwable) {
            }
        }

        // 未授权 UsageStats 时点提示直接跳授权页
        hint.setOnClickListener {
            try {
                appContext.startActivity(
                    android.content.Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS)
                        .addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK)
                )
            } catch (e: Throwable) {
                toast("无法打开使用情况访问设置")
            }
        }
    }

    private fun switchTab(foreground: Boolean) {
        if (foregroundTab == foreground) return
        foregroundTab = foreground
        tabFg.setTextColor(if (foreground) 0xFFC62828.toInt() else 0xFF6E6E6E.toInt())
        tabBg.setTextColor(if (foreground) 0xFF6E6E6E.toInt() else 0xFFC62828.toInt())
        reload(keepScroll = false)
    }

    /** 标题栏拖动：只改 WindowManager.LayoutParams，不重建窗口。 */
    private fun setupDrag(view: View) {
        val bar = view.findViewById<View>(R.id.pm_title_bar) ?: return
        var downX = 0f
        var downY = 0f
        var startX = 0
        var startY = 0
        bar.setOnTouchListener { _, ev ->
            val params = lp ?: return@setOnTouchListener false
            when (ev.action) {
                MotionEvent.ACTION_DOWN -> {
                    downX = ev.rawX
                    downY = ev.rawY
                    startX = params.x
                    startY = params.y
                    true
                }
                MotionEvent.ACTION_MOVE -> {
                    params.x = startX + (ev.rawX - downX).toInt()
                    params.y = startY + (ev.rawY - downY).toInt()
                    try {
                        root?.let { wm.updateViewLayout(it, params) }
                    } catch (e: Throwable) {
                    }
                    true
                }
                else -> false
            }
        }
    }

    /** 刷新顶部通道状态：区分「未启动 / 未授权 / 已就绪」，避免只看到"无响应"。 */
    private fun updateChannelStatus() {
        if (!::channel.isInitialized) return
        val running = try {
            com.claire.guard.SetupGuideActivity.shizukuRunning()
        } catch (e: Throwable) {
            false
        }
        val granted = try {
            com.claire.guard.ShizukuShell.shizukuGranted()
        } catch (e: Throwable) {
            false
        }
        val dhizuku = DhizukuActionExecutor.isReady(appContext)

        val star = when {
            !running -> "未启动（点此去权限中心启动）"
            !granted -> "未授权（点此去权限中心授权）"
            else -> "已就绪"
        }
        channel.text = "内置特权：" + star + "　Dhizuku：" + (if (dhizuku) "已授权" else "未授权")
        channel.setTextColor(
            if (running && granted) 0xFF1B873F.toInt() else 0xFFC62828.toInt()
        )
    }

    /** 长按右键菜单：PopupWindow 出现在手指附近，点击外部关闭。 */
    private fun showPopup(anchor: View, item: AppProcessItem) {
        val view = root ?: return
        popup?.dismiss()
        val content = LayoutInflater.from(appContext)
            .inflate(R.layout.popup_process_actions, null, false)

        val pw = PopupWindow(
            content,
            LinearLayout.LayoutParams.WRAP_CONTENT,
            LinearLayout.LayoutParams.WRAP_CONTENT,
            true
        )
        pw.setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
        pw.isOutsideTouchable = true
        pw.elevation = dp(8).toFloat()
        // 悬浮窗不是 Activity 窗口：不指定 overlay 类型会在部分 ROM 上抛
        // BadTokenException（表现为长按菜单打不开、点击无响应）
        try {
            pw.windowLayoutType = WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY
        } catch (e: Throwable) {
        }
        popup = pw

        content.findViewById<View>(R.id.popup_stop).setOnClickListener {
            pw.dismiss()
            actionController.execute(ProcessAction.STOP, item, hiddenMode)
        }
        content.findViewById<View>(R.id.popup_uninstall).setOnClickListener {
            pw.dismiss()
            actionController.execute(ProcessAction.UNINSTALL, item, hiddenMode)
        }
        content.findViewById<View>(R.id.popup_force_stop).setOnClickListener {
            pw.dismiss()
            actionController.execute(ProcessAction.FORCE_STOP, item, hiddenMode)
        }

        val loc = IntArray(2)
        anchor.getLocationOnScreen(loc)
        try {
            pw.showAtLocation(view, Gravity.TOP or Gravity.START, loc[0], loc[1] + anchor.height)
        } catch (e: Throwable) {
            toast("菜单打开失败")
        }
    }

    private fun reload(keepScroll: Boolean) {
        if (loading) return
        loading = true
        val first = (recycler.layoutManager as? LinearLayoutManager)
            ?.findFirstVisibleItemPosition() ?: 0
        io.execute {
            val list = try {
                repo.load(showSystem, foregroundTab)
            } catch (e: Throwable) {
                emptyList()
            }
            val hasUsage = repo.hasUsageAccess()
            main.post {
                loading = false
                if (root == null) return@post
                updateChannelStatus()
                adapter.submit(list)
                if (keepScroll && first > 0) {
                    (recycler.layoutManager as? LinearLayoutManager)?.scrollToPosition(first)
                }
                hint.visibility = if (hasUsage) View.GONE else View.VISIBLE
                hint.text = "未授权「使用情况访问」：前台/后台判定与近期应用受限，点此去授权"
            }
        }
    }

    private fun actionName(action: ProcessAction): String = when (action) {
        ProcessAction.STOP -> "Shizuku 停止"
        ProcessAction.UNINSTALL -> "Dhizuku 卸载"
        ProcessAction.FORCE_STOP -> "强行停止"
    }

    private fun toast(msg: String) {
        main.post {
            try {
                Toast.makeText(appContext, msg, Toast.LENGTH_SHORT).show()
            } catch (e: Throwable) {
            }
        }
    }

    private fun dp(v: Int): Int =
        (appContext.resources.displayMetrics.density * v + 0.5f).toInt()
}
