package com.claire.guard;

import android.app.Activity;
import android.app.AlertDialog;
import android.graphics.Typeface;
import android.os.Bundle;
import android.text.TextUtils;
import android.view.View;
import android.view.ViewGroup;
import android.widget.BaseAdapter;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import org.json.JSONObject;

import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Calendar;
import java.util.Date;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;

/**
 * 命令拦截记录：结构化 JSON 日志列表 + 今日/本周统计 + 周报对话框。
 * 入口：紧急介入页「查看详情」、通知栏拦截通知。
 */
public class CommandLogActivity extends Activity {

    private ListView listView;
    private TextView statText;
    private final List<String> logs = new ArrayList<>();

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        buildUi();
    }

    @Override
    protected void onResume() {
        super.onResume();
        refresh();
    }

    private void buildUi() {
        int pad = (int) (getResources().getDisplayMetrics().density * 16);
        int pad8 = pad / 2;

        ScrollView scroll = new ScrollView(this);
        scroll.setBackgroundResource(R.drawable.bg_glass_screen);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(pad, pad, pad, pad);
        scroll.addView(root);
        setContentView(scroll);

        TextView title = new TextView(this);
        title.setText("命令拦截记录");
        title.setTextSize(22);
        title.setTypeface(null, Typeface.BOLD);
        title.setTextColor(0xFFC62828);
        root.addView(title);

        TextView sub = new TextView(this);
        sub.setText("高危命令识别与拦截 · 结构化事件日志（环形保存最近 300 条）");
        sub.setTextSize(12);
        sub.setTextColor(0xFF6E6E6E);
        sub.setPadding(0, pad8 / 2, 0, pad8);
        root.addView(sub);

        statText = new TextView(this);
        statText.setTextSize(13);
        statText.setTextColor(0xFF212121);
        statText.setPadding(0, 0, 0, pad8);
        root.addView(statText);

        listView = new ListView(this);
        listView.setDividerHeight(1);
        listView.setAdapter(new BaseAdapter() {
            @Override
            public int getCount() {
                return logs.size();
            }

            @Override
            public Object getItem(int position) {
                return logs.get(position);
            }

            @Override
            public long getItemId(int position) {
                return position;
            }

            @Override
            public View getView(int position, View convertView, ViewGroup parent) {
                return rowFor(logs.get(position));
            }
        });
        root.addView(listView);

        LinearLayout btnRow = new LinearLayout(this);
        btnRow.setOrientation(LinearLayout.HORIZONTAL);
        btnRow.setPadding(0, pad8, 0, 0);
        root.addView(btnRow);

        Button weekly = new Button(this);
        weekly.setText("本周统计");
        weekly.setBackgroundResource(R.drawable.bg_glass_button);
        weekly.setTextColor(0xFFFFFFFF);
        weekly.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                showWeeklyReport();
            }
        });
        btnRow.addView(weekly);

        Button clear = new Button(this);
        clear.setText("清空记录");
        clear.setBackgroundResource(R.drawable.bg_glass_button);
        clear.setTextColor(0xFFFFFFFF);
        clear.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                new AlertDialog.Builder(CommandLogActivity.this)
                        .setTitle("清空拦截记录？")
                        .setMessage("清空后无法恢复，统计数字保留。")
                        .setPositiveButton("清空", new android.content.DialogInterface.OnClickListener() {
                            @Override
                            public void onClick(android.content.DialogInterface d, int which) {
                                Prefs.clearShieldLogs(CommandLogActivity.this);
                                refresh();
                                Toast.makeText(CommandLogActivity.this, "已清空", Toast.LENGTH_SHORT).show();
                            }
                        })
                        .setNegativeButton("取消", null)
                        .show();
            }
        });
        btnRow.addView(clear);
    }

    private void refresh() {
        logs.clear();
        logs.addAll(Prefs.getShieldLogs(this));
        stats(this, statText);
        listView.setAdapter(listView.getAdapter());
    }

    /** 统计卡：今日/本周拦截总数，加密/明文/中危/放行分布。 */
    static void stats(android.content.Context c, TextView tv) {
        String today = new SimpleDateFormat("yyyy-MM-dd", Locale.getDefault()).format(new Date());
        Calendar cal = Calendar.getInstance();
        int weekTotal = 0, weekEnc = 0, weekPlain = 0, weekMed = 0, weekAllow = 0;
        int dayTotal = 0, dayEnc = 0, dayPlain = 0, dayMed = 0, dayAllow = 0;
        try {
            JSONObject all = new JSONObject(Prefs.getShieldStatsJson(c));
            for (int back = 0; back < 7; back++) {
                String key = new SimpleDateFormat("yyyy-MM-dd", Locale.getDefault())
                        .format(cal.getTime());
                JSONObject d = all.optJSONObject(key);
                int tot = d == null ? 0 : d.optInt("total");
                int enc = d == null ? 0 : d.optInt("enc");
                int plain = d == null ? 0 : d.optInt("plain");
                int med = d == null ? 0 : d.optInt("med");
                int allow = d == null ? 0 : d.optInt("allow");
                weekTotal += tot; weekEnc += enc; weekPlain += plain; weekMed += med; weekAllow += allow;
                if (key.equals(today)) {
                    dayTotal = tot; dayEnc = enc; dayPlain = plain; dayMed = med; dayAllow = allow;
                }
                cal.add(Calendar.DAY_OF_MONTH, -1);
            }
        } catch (Exception ignored) {
        }
        tv.setText("今日拦截 " + dayTotal + " · 本周拦截 " + weekTotal
                + "\n加密 " + weekEnc + " · 明文 " + weekPlain + " · 中危提醒 " + weekMed + " · 放行 " + weekAllow
                + "（周口径近 7 天）");
    }

    /** 周报：逐日明细对话框。 */
    private void showWeeklyReport() {
        Calendar cal = Calendar.getInstance();
        StringBuilder sb = new StringBuilder();
        int weekTotal = 0;
        try {
            JSONObject all = new JSONObject(Prefs.getShieldStatsJson(this));
            for (int back = 0; back < 7; back++) {
                String key = new SimpleDateFormat("yyyy-MM-dd", Locale.getDefault()).format(cal.getTime());
                String mmdd = key.substring(5);
                JSONObject d = all.optJSONObject(key);
                int tot = d == null ? 0 : d.optInt("total");
                weekTotal += tot;
                sb.append(mmdd).append("：拦截 ").append(tot);
                if (d != null) {
                    sb.append("（加密 ").append(d.optInt("enc"))
                            .append(" 明文 ").append(d.optInt("plain"))
                            .append(" 中危 ").append(d.optInt("med"))
                            .append(" 放行 ").append(d.optInt("allow")).append("）");
                }
                sb.append('\n');
                cal.add(Calendar.DAY_OF_MONTH, -1);
            }
        } catch (Exception ignored) {
        }
        new AlertDialog.Builder(this)
                .setTitle("本周拦截周报（近 7 天共拦截 " + weekTotal + " 次）")
                .setMessage(sb.toString())
                .setPositiveButton("好的", null)
                .show();
    }

    private View rowFor(String line) {
        int pad8 = (int) (getResources().getDisplayMetrics().density * 8);
        LinearLayout col = new LinearLayout(this);
        col.setOrientation(LinearLayout.VERTICAL);
        col.setPadding(pad8, pad8 / 2, pad8, pad8 / 2);

        String t = "", pkg = "", cat = "", level = "", action = "", cmd = "";
        try {
            JSONObject o = new JSONObject(line);
            t = o.optString("t");
            pkg = o.optString("pkg");
            cat = o.optString("cat");
            level = o.optString("level");
            action = o.optString("action");
            cmd = o.optString("cmd");
        } catch (Exception ignored) {
        }

        TextView head = new TextView(this);
        head.setText((t.isEmpty() ? "" : t + "  ") + cat + "  [" + level + "]  "
                + (CommandShieldEvent.ACTION_EXEMPT.equals(action) ? "豁免"
                : CommandShieldEvent.ACTION_ALLOW_ONCE.equals(action) ? "已放行" : "已阻止"));
        head.setTextSize(13);
        head.setTypeface(null, Typeface.BOLD);
        head.setTextColor(CommandShieldEvent.LEVEL_HIGH.equals(level) ? 0xFFC62828
                : CommandShieldEvent.LEVEL_MED.equals(level) ? 0xFFEF6C00 : 0xFF6E6E6E);
        col.addView(head);

        if (!pkg.isEmpty()) {
            TextView p = new TextView(this);
            p.setText(pkg);
            p.setTextSize(11);
            p.setTypeface(Typeface.MONOSPACE);
            p.setTextColor(0xFF6E6E6E);
            col.addView(p);
        }
        if (!TextUtils.isEmpty(cmd)) {
            TextView c = new TextView(this);
            String preview = cmd.replace('\n', ' ');
            if (preview.length() > 60) preview = preview.substring(0, 60) + "…";
            c.setText(preview);
            c.setTextSize(10);
            c.setTypeface(Typeface.MONOSPACE);
            c.setTextColor(0xFF6E6E6E);
            col.addView(c);
        }
        return col;
    }
}