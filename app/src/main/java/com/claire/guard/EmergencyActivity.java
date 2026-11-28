package com.claire.guard;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Typeface;
import android.media.AudioManager;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.view.Gravity;
import android.view.View;
import android.view.Window;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.util.LinkedHashSet;

/**
 * 紧急介入面板（1.2 秒内按下触发键位序列——默认 音量加→音量减→音量加，可在防护设置修改；也可从监控页进入）。
 *
 * 触发即静音：立即把媒体/铃声/通知/闹钟音量全部降为 0——锁机/勒索木马常靠大音量
 * 施压或制造混乱，静音同时掐断它的听觉干扰面。
 *
 * 面板持续轮询前台应用并按出现顺序列出，用户可对一个应用「切断」
 * （走与正常处置完全相同的流程：吊销危险权限 + 结束进程，防御介入方式），
 * 或对列表内全部应用「全部切断」。默认桌面与白名单应用不会被列入切断。
 */
public class EmergencyActivity extends Activity {

    /** 同一时间只允许一个紧急介入面板；重复告警合并到当前实例。 */
    private static final long LAUNCH_GAP_MS = 1500;
    private static long lastLaunchAt;
    private static boolean alive;

    /**
     * 统一拉起入口：面板已存在时不再叠新的 Activity，
     * 避免病毒连续触发多条告警时把系统堆到卡死。
     */
    public static boolean launch(Context c, Intent intent, boolean force) {
        if (c == null || intent == null) return false;
        synchronized (EmergencyActivity.class) {
            long now = SystemClock.elapsedRealtime();
            if (alive && !force) return false;
            if (!force && now - lastLaunchAt < LAUNCH_GAP_MS) return false;
            lastLaunchAt = now;
            alive = true;
            try {
                c.startActivity(intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK
                        | Intent.FLAG_ACTIVITY_CLEAR_TOP
                        | Intent.FLAG_ACTIVITY_SINGLE_TOP));
                return true;
            } catch (Throwable t) {
                alive = false;
                return false;
            }
        }
    }

    public static boolean launch(Context c) {
        return launch(c, new Intent(c, EmergencyActivity.class), false);
    }

    /** 面板状态轮询 500ms（原 1 秒加快）：手动紧急介入要求处置进度即时可见。 */
    private static final long POLL_MS = 500;
    private static final int MAX_ROWS = 8;

    private final Handler handler = new Handler(Looper.getMainLooper());
    private final LinkedHashSet<String> seen = new LinkedHashSet<>();

    private LinearLayout listBox;
    private TextView fgText;
    private TextView msgText;
    private boolean listDirty = true;
    /** 音量压制报告（后台压制线程回填到面板文字）。 */
    private String capReport = "";
    /** 面板是否以悬浮窗层（TYPE_APPLICATION_OVERLAY）显示。 */
    private boolean overlayMode;

    private final Runnable tick = new Runnable() {
        @Override
        public void run() {
            String fg = AutoGrantService.currentFgPkg();
            if (fg.isEmpty()) {
                fgText.setText("当前前台：未知（需开启无障碍）");
            } else if (fg.equals(getPackageName())) {
                fgText.setText("当前前台：疾风反病毒（紧急介入面板）");
            } else {
                fgText.setText("当前前台：" + labelOf(fg));
                if (!seen.contains(fg)) {
                    seen.add(fg);
                    listDirty = true;
                }
            }
            if (listDirty) {
                listDirty = false;
                rebuildList();
            }
            handler.postDelayed(this, POLL_MS);
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        alive = true;
        requestWindowFeature(Window.FEATURE_NO_TITLE);
        applyOverlayType();
        // 命令拦截事件渲染：引擎发布（CommandShieldBus）→ 本页订阅。拦截模式不静音、不轮询，
        // 原音量键触发路径行为完全不变。
        CommandShieldEvent shieldEv = CommandShieldBus.take();
        if (shieldEv != null) {
            buildShieldUi(shieldEv);
            return;
        }
        startVolumeCap();
        buildUi();
        showPluginAlertIfAny(getIntent());
        handler.post(tick);
        Prefs.addLog(this, "紧急介入：面板已打开（"
                + (overlayMode ? "悬浮窗层，可压在病毒锁机界面上方"
                               : "普通 Activity 层，未获悬浮窗权限")
                + "），已启动音量压制（阈值 " + Prefs.getVolumeCap(this) + "%）");
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        showPluginAlertIfAny(intent);
    }

    /** 把插件告警内容合并到当前面板，不重复建 Activity。 */
    private void showPluginAlertIfAny(Intent intent) {
        if (intent == null || msgText == null) return;
        String alert = intent.getStringExtra("plugin_alert");
        if (alert == null || alert.isEmpty()) return;
        msgText.setText(alert + "\n\n" + msgText.getText());
    }

    /**
     * 把面板窗口提升为悬浮窗层（TYPE_APPLICATION_OVERLAY），
     * 以便压在病毒锁机/钓鱼悬浮窗之上（应用层 Activity 会被悬浮窗层压住）。
     * 未获悬浮窗权限时保持普通 Activity，功能与界面完全不变。
     */
    private void applyOverlayType() {
        try {
            if (android.provider.Settings.canDrawOverlays(this)) {
                getWindow().setType(WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY);
                overlayMode = true;
            }
        } catch (Exception ignored) {
            // 个别 ROM 拒绝时静默降级为普通 Activity
            overlayMode = false;
        }
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        alive = false;
        handler.removeCallbacks(tick);
        handler.removeCallbacks(capTick);
    }

    /**
     * 持续音量压制：面板打开期间每秒检查一次，任一路音量超过阈值（默认 5%）立即压回，
     * 压制走 adb shell（Shizuku）`media volume` + 应用内 AudioManager 双通道。
     * 病毒反复拉满音量也会被逐次压回，而不是只静音一次。
     */
    private void startVolumeCap() {
        handler.post(capTick);
    }

    private final Runnable capTick = new Runnable() {
        @Override
        public void run() {
            VolumeCap.capAsync(EmergencyActivity.this, new VolumeCap.Callback() {
                @Override
                public void onDone(String report) {
                    capReport = report;
                }
            });
            // 报告文字：面板刚开时先给出提示，压制完成后回填实际结果
            if (msgText != null) {
                final int cap = Prefs.getVolumeCap(EmergencyActivity.this);
                msgText.setText("音量压制中：超过 " + cap + "% 的音量会被立即压回"
                        + (capReport.isEmpty() ? "…" : "（" + capReport + "）")
                        + "\n\n下方按出现顺序列出最近的前台应用。"
                        + "「切断」走与自动处置完全相同的流程：吊销该应用危险权限并结束进程（不卸载）。");
            }
            handler.postDelayed(this, 1000);
        }
    };

    private void buildUi() {
        int pad = (int) (getResources().getDisplayMetrics().density * 16);
        int pad8 = pad / 2;

        ScrollView scroll = new ScrollView(this);
        // 白底渐变：与疾风主界面 / 防护设置一致的 Pixel 扁平风格，
        // 不再使用深红"危险面板"外观（避免与游龙类工具的界面混淆）。
        scroll.setBackgroundResource(R.drawable.bg_glass_screen);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(pad, pad, pad, pad);
        scroll.addView(root);
        setContentView(scroll);

        TextView title = new TextView(this);
        title.setText("紧急介入");
        title.setTextSize(22);
        title.setTypeface(null, Typeface.BOLD);
        title.setTextColor(0xFFC62828);
        root.addView(title);

        TextView subtitle = new TextView(this);
        subtitle.setText("屏幕已被接管：可疑应用可立即切断，音量超过阈值会被压回。");
        subtitle.setTextSize(13);
        subtitle.setTextColor(0xFF6E6E6E);
        subtitle.setPadding(0, pad8 / 2, 0, 0);
        root.addView(subtitle);

        // 当前前台 + 音量压制状态：白色卡片承载
        LinearLayout statusCard = new LinearLayout(this);
        statusCard.setOrientation(LinearLayout.VERTICAL);
        statusCard.setBackgroundResource(R.drawable.bg_glass_card);
        statusCard.setPadding(pad, pad, pad, pad);
        LinearLayout.LayoutParams cardLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        cardLp.topMargin = pad;
        root.addView(statusCard, cardLp);

        TextView statusLabel = new TextView(this);
        statusLabel.setText("当前前台应用");
        statusLabel.setTextSize(12);
        statusLabel.setTextColor(0xFF6E6E6E);
        statusCard.addView(statusLabel);

        fgText = new TextView(this);
        fgText.setTextSize(16);
        fgText.setTypeface(null, Typeface.BOLD);
        fgText.setTextColor(0xFF212121);
        fgText.setPadding(0, pad8 / 2, 0, 0);
        statusCard.addView(fgText);

        msgText = new TextView(this);
        msgText.setText("音量压制中：超过 " + Prefs.getVolumeCap(this) + "% 的音量会被立即压回…"
                + "\n下方按出现顺序列出最近的前台应用，「切断」会吊销其危险权限并结束进程（不卸载）。");
        msgText.setTextSize(12);
        msgText.setTextColor(0xFF6E6E6E);
        msgText.setLineSpacing(0, 1.35f);
        msgText.setPadding(0, pad8, 0, 0);
        statusCard.addView(msgText);

        TextView listTitle = new TextView(this);
        listTitle.setText("最近前台应用（新→旧）");
        listTitle.setTextSize(14);
        listTitle.setTypeface(null, Typeface.BOLD);
        listTitle.setTextColor(0xFF212121);
        listTitle.setPadding(0, pad, 0, pad8);
        root.addView(listTitle);

        listBox = new LinearLayout(this);
        listBox.setOrientation(LinearLayout.VERTICAL);
        root.addView(listBox);

        Button stopAll = new Button(this);
        stopAll.setText("全部切断");
        stopAll.setTextSize(15);
        stopAll.setBackgroundResource(R.drawable.bg_glass_button_danger);
        stopAll.setTextColor(0xFFFFFFFF);
        stopAll.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                for (String pkg : seen.toArray(new String[0])) {
                    cutOne(pkg);
                }
            }
        });
        LinearLayout.LayoutParams stopLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                (int) (getResources().getDisplayMetrics().density * 48));
        stopLp.topMargin = pad;
        root.addView(stopAll, stopLp);

        Button close = new Button(this, null, android.R.attr.borderlessButtonStyle);
        close.setText("关闭面板");
        close.setTextSize(14);
        close.setTextColor(0xFF6E6E6E);
        close.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                finish();
            }
        });
        root.addView(close);
    }

    private void rebuildList() {
        listBox.removeAllViews();
        int pad8 = (int) (getResources().getDisplayMetrics().density * 8);
        int count = 0;
        for (String pkg : seen) {
            if (count++ >= MAX_ROWS) break;
            listBox.addView(rowFor(pkg, pad8));
        }
        if (seen.isEmpty()) {
            TextView empty = new TextView(this);
            empty.setText("暂无前台记录");
            empty.setTextColor(0xFF8A8A8A);
            empty.setPadding(0, pad8, 0, pad8);
            listBox.addView(empty);
        }
    }

    private View rowFor(final String pkg, int pad8) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setBackgroundResource(R.drawable.bg_glass_card);
        row.setPadding(pad8, pad8, pad8, pad8);
        LinearLayout.LayoutParams rowLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        rowLp.topMargin = pad8;
        row.setLayoutParams(rowLp);

        LinearLayout textCol = new LinearLayout(this);
        textCol.setOrientation(LinearLayout.VERTICAL);
        textCol.setLayoutParams(new LinearLayout.LayoutParams(0,
                LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        TextView name = new TextView(this);
        name.setText(labelOf(pkg));
        name.setTextSize(15);
        name.setTextColor(0xFF212121);
        textCol.addView(name);
        TextView pkgView = new TextView(this);
        pkgView.setText(pkg);
        pkgView.setTextSize(11);
        pkgView.setTextColor(0xFF6E6E6E);
        pkgView.setPadding(0, 2, 0, 0);
        textCol.addView(pkgView);
        row.addView(textCol);

        if (Prefs.isWhitelisted(this, pkg) || MonitorEngine.isHomeDefault(this, pkg)) {
            TextView skip = new TextView(this);
            skip.setText(pkg.equals(getPackageName())
                    ? "本应用" : (MonitorEngine.isHomeDefault(this, pkg) ? "默认桌面（保护）" : "白名单"));
            skip.setTextSize(12);
            skip.setTextColor(0xFF8A8A8A);
            row.addView(skip);
            return row;
        }

        Button cut = new Button(this, null, android.R.attr.borderlessButtonStyle);
        cut.setText("切断");
        cut.setTextSize(14);
        cut.setTextColor(0xFFC62828);
        cut.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                cutOne(pkg);
            }
        });
        row.addView(cut);
        return row;
    }

    /** 对单个应用执行与自动拦截完全一致的处置流水线（后台线程）：结束进程 → 冻结 → 复活探测 → 吊销全部危险权限。 */
    private void cutOne(final String pkg) {
        final PackageManager pm = getPackageManager();
        final String label = labelOf(pkg);
        new Thread(new Runnable() {
            @Override
            public void run() {
                MonitorEngine.AppRisk risk = MonitorEngine.assess(EmergencyActivity.this, pkg);
                final String result;
                if (risk == null) {
                    result = "评估失败（应用不可见或已加白）";
                } else {
                    // 与自动拦截同一套流水线：结束进程 → 冻结应用 → 复活探测（复活则再杀）→ 吊销全部危险权限
                    int count = MonitorEngine.cut(EmergencyActivity.this, risk);
                    result = count >= 0
                            ? "已结束进程并冻结，吊销 " + count + " 项危险权限"
                            : "已结束进程（Dhizuku 未授权，未能冻结/吊销权限）";
                }
                Prefs.addLog(EmergencyActivity.this,
                        "紧急介入：手动切断「" + label + "」——" + result);
                runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        Toast.makeText(EmergencyActivity.this, label + "：" + result,
                                Toast.LENGTH_LONG).show();
                    }
                });
            }
        }).start();
    }

    /**
     * 高危命令拦截事件渲染（订阅 CommandShieldBus 发布的结构化事件）。
     * 要素：类别徽章（两类统一样式）、应用名+包名（等宽/可复制）、按类别自动生成威胁描述、
     * 命令默认折叠前 120 字符（展开含解码/特征证据）、四个处置按钮（阻止并结束/本次放行/加白/查看详情）。
     */
    private void buildShieldUi(final CommandShieldEvent ev) {
        int pad = (int) (getResources().getDisplayMetrics().density * 16);
        int pad8 = pad / 2;
        final boolean med = CommandShieldEvent.LEVEL_MED.equals(ev.level);
        final String pkg = ev.pkg == null ? "" : ev.pkg;
        final String label = pkg.isEmpty() ? "未知来源" : labelOf(pkg);

        ScrollView scroll = new ScrollView(this);
        scroll.setBackgroundResource(R.drawable.bg_glass_screen);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(pad, pad, pad, pad);
        scroll.addView(root);
        setContentView(scroll);

        // 顶部类别徽章（危险色统一样式，文案严格二选一不混淆）
        TextView badge = new TextView(this);
        badge.setText(ev.threatCategory);
        badge.setTextSize(14);
        badge.setTypeface(null, Typeface.BOLD);
        badge.setTextColor(0xFFFFFFFF);
        badge.setBackgroundResource(R.drawable.bg_emergency_badge);
        badge.setPadding(pad8, pad8 / 2, pad8, pad8 / 2);
        badge.setContentDescription("威胁类别：" + ev.threatCategory);
        root.addView(badge);

        TextView status = new TextView(this);
        status.setText(med ? "已默认阻止 · 待二次确认" : "已直接阻止");
        status.setTextSize(15);
        status.setTypeface(null, Typeface.BOLD);
        status.setTextColor(0xFFC62828);
        status.setPadding(0, pad8 / 2, 0, 0);
        root.addView(status);

        TextView title = new TextView(this);
        title.setText(med ? "发现可疑编码命令" : "检测到高危命令");
        title.setTextSize(22);
        title.setTypeface(null, Typeface.BOLD);
        title.setTextColor(0xFFC62828);
        title.setPadding(0, pad8 / 2, 0, pad8);
        root.addView(title);

        // 发起应用：应用名与包名独立展示，包名等宽字体、点击一键复制
        TextView appName = new TextView(this);
        appName.setText(label);
        appName.setTextSize(16);
        appName.setTypeface(null, Typeface.BOLD);
        appName.setTextColor(0xFF212121);
        root.addView(appName);

        final TextView pkgView = new TextView(this);
        pkgView.setText(pkg);
        pkgView.setTextSize(12);
        pkgView.setTypeface(Typeface.MONOSPACE);
        pkgView.setTextColor(0xFF6E6E6E);
        pkgView.setPadding(0, 0, 0, pad8);
        pkgView.setContentDescription("发起应用包名，点击复制");
        pkgView.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                try {
                    ClipboardManager cm = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
                    cm.setPrimaryClip(ClipData.newPlainText("pkg", pkg));
                    Toast.makeText(EmergencyActivity.this, "包名已复制", Toast.LENGTH_SHORT).show();
                } catch (Exception ignored) {
                }
            }
        });
        root.addView(pkgView);

        // 威胁描述：按类别自动生成
        TextView desc = new TextView(this);
        String descText;
        if (CommandShieldEvent.CAT_PLAIN.equals(ev.threatCategory)) {
            descText = "命令包含高危明文操作（如 dd 写盘/rm -rf/remount），已直接阻止";
        } else if (med) {
            descText = "命令疑似经过加密或编码，解码为未知内容，已默认阻止，请在下方确认是否继续";
        } else {
            descText = "命令疑似经过加密或编码，可能用于隐藏真实操作，已直接阻止";
        }
        desc.setText(descText);
        desc.setTextSize(13);
        desc.setTextColor(0xFF6E6E6E);
        desc.setPadding(0, 0, 0, pad8);
        root.addView(desc);

        // 命令内容：默认折叠展示前 120 字符，点击展开完整命令
        TextView cmdTitle = new TextView(this);
        cmdTitle.setText("命令内容");
        cmdTitle.setTextSize(13);
        cmdTitle.setTypeface(null, Typeface.BOLD);
        cmdTitle.setTextColor(0xFF6E6E6E);
        root.addView(cmdTitle);

        final String full = ev.cmdRaw == null ? "" : ev.cmdRaw;
        final boolean longCmd = full.length() > 120;
        final String preview = longCmd ? full.substring(0, 120) : full;
        final TextView cmdBody = new TextView(this);
        cmdBody.setText(preview);
        cmdBody.setTextSize(11);
        cmdBody.setTypeface(Typeface.MONOSPACE);
        cmdBody.setTextColor(0xFF6E6E6E);
        root.addView(cmdBody);
        if (longCmd) {
            final TextView toggle = new TextView(this);
            toggle.setText("展开完整命令 ▾");
            toggle.setTextSize(12);
            toggle.setTextColor(0xFFC62828);
            toggle.setPadding(0, pad8 / 3, 0, pad8);
            toggle.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    boolean expanded = cmdBody.getText().length() == full.length();
                    cmdBody.setText(expanded ? preview : full);
                    toggle.setText(expanded ? "展开完整命令 ▾" : "收起 ▲");
                }
            });
            root.addView(toggle);
        }

        // 解码/特征证据行
        StringBuilder evd = new StringBuilder();
        if (!ev.hitEncTypes.isEmpty()) evd.append("命中编码：").append(CommandShieldEvent.join(ev.hitEncTypes));
        if (!ev.hitPlainRules.isEmpty()) {
            if (evd.length() > 0) evd.append('\n');
            evd.append("明文规则：").append(CommandShieldEvent.join(ev.hitPlainRules));
        }
        if (!ev.decMagic.isEmpty() || ev.decLayers > 0 || !ev.decNote.isEmpty()) {
            if (evd.length() > 0) evd.append('\n');
            evd.append("解码：");
            if (!ev.decMagic.isEmpty()) evd.append("魔数=").append(ev.decMagic).append(' ');
            if (!ev.decEntries.isEmpty()) evd.append("条目=").append(ev.decEntries).append(' ');
            if (!ev.decScripts.isEmpty()) evd.append("定性=").append(ev.decScripts).append(' ');
            if (ev.decLayers > 0) evd.append("层数=").append(ev.decLayers).append(' ');
            if (ev.decSize > 0) evd.append("大小=").append(ev.decSize).append("B ");
            if (!ev.decNote.isEmpty()) evd.append('(').append(ev.decNote).append(')');
        }
        TextView evidence = new TextView(this);
        evidence.setText(evd.toString());
        evidence.setTextSize(11);
        evidence.setTextColor(0xFF6E6E6E);
        evidence.setPadding(0, 0, 0, pad8);
        root.addView(evidence);

        // 操作按钮
        Button kill = new Button(this);
        kill.setText(med ? "保持阻止并结束该应用" : "阻止并结束该应用");
        kill.setBackgroundResource(R.drawable.bg_glass_button_danger);
        kill.setTextColor(0xFFFFFFFF);
        kill.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                if (pkg.isEmpty()) {
                    Toast.makeText(EmergencyActivity.this, "无法识别命令来源应用", Toast.LENGTH_SHORT).show();
                    return;
                }
                Prefs.addLog(EmergencyActivity.this,
                        "命令拦截：结束「" + label + "」" + (med ? "（二次确认）" : "（默认处置）"));
                cutOne(pkg); // 与自动拦截完全一致的处置流水线
                finish();
            }
        });
        root.addView(kill);

        Button allow = new Button(this);
        allow.setText("本次放行");
        allow.setBackgroundResource(R.drawable.bg_glass_card);
        allow.setTextColor(0xFFC62828);
        allow.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                new AlertDialog.Builder(EmergencyActivity.this)
                        .setTitle("确认放行？")
                        .setMessage("放行后 24 小时内相同命令不再重复拦截（仍会记录日志）。")
                        .setPositiveButton("放行", new android.content.DialogInterface.OnClickListener() {
                            @Override
                            public void onClick(android.content.DialogInterface d, int which) {
                                Prefs.addExempt(EmergencyActivity.this, ev.fingerprint, 24);
                                Prefs.recordShieldStat(EmergencyActivity.this, null, ev.level,
                                        ev.threatCategory, CommandShieldEvent.ACTION_ALLOW_ONCE);
                                Prefs.addLog(EmergencyActivity.this,
                                        "命令拦截：用户放行「" + label + "」命令（指纹 " + ev.fingerprint + "，豁免 24h）");
                                finish();
                            }
                        })
                        .setNegativeButton("取消", null)
                        .show();
            }
        });
        root.addView(allow);

        Button whitelist = new Button(this);
        whitelist.setText("加入白名单");
        whitelist.setBackgroundResource(R.drawable.bg_glass_card);
        whitelist.setTextColor(0xFFC62828);
        whitelist.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                if (pkg.isEmpty()) {
                    Toast.makeText(EmergencyActivity.this, "无法识别命令来源应用", Toast.LENGTH_SHORT).show();
                    return;
                }
                boolean added = Prefs.addWhitelist(EmergencyActivity.this, pkg);
                Toast.makeText(EmergencyActivity.this, added ? "已加入白名单" : "该应用已在白名单",
                        Toast.LENGTH_SHORT).show();
                startActivity(new Intent(EmergencyActivity.this, WhitelistActivity.class));
            }
        });
        root.addView(whitelist);

        Button detail = new Button(this);
        detail.setText("查看详情");
        detail.setBackgroundResource(R.drawable.bg_glass_card);
        detail.setTextColor(0xFFC62828);
        detail.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                startActivity(new Intent(EmergencyActivity.this, CommandLogActivity.class));
            }
        });
        root.addView(detail);

        Prefs.addLog(this, "命令拦截：" + ev.threatCategory + "（" + ev.level + "）来源：" + label
                + "，" + (med ? "待二次确认" : "已直接阻止"));
    }

    private String labelOf(String pkg) {
        try {
            return pm().getApplicationInfo(pkg, 0).loadLabel(pm()).toString();
        } catch (Exception e) {
            return pkg;
        }
    }

    private PackageManager pm() {
        return getPackageManager();
    }
}
