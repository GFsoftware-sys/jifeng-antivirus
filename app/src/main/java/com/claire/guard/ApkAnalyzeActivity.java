package com.claire.guard;

import android.app.Activity;
import android.content.Intent;
import android.database.Cursor;
import android.graphics.Typeface;
import android.net.Uri;
import android.os.Bundle;
import android.provider.OpenableColumns;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;

/**
 * APK 分析页：用户选择一个 apk（系统文件选择器，不申请存储权限），
 * 疾风在本机拆包分析（完全离线）——清单/权限/组件/DEX 特征/签名指纹，
 * 给出风险评分与结论。不上传文件、不消耗流量、不调用任何外部服务。
 */
public class ApkAnalyzeActivity extends Activity {

    private static final int REQ_PICK_APK = 1001;

    private TextView statusText;
    private TextView reportText;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(buildUi());
    }

    private View buildUi() {
        int pad = dp(16);

        ScrollView scroll = new ScrollView(this);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(pad, pad, pad, pad);
        scroll.addView(root);

        TextView title = new TextView(this);
        title.setText("APK 分析");
        title.setTextSize(20);
        title.setTypeface(null, Typeface.BOLD);
        title.setTextColor(0xFFC62828);
        root.addView(title);

        TextView desc = new TextView(this);
        desc.setText("选择一个 apk 文件，疾风会在本机拆包分析：清单信息、敏感权限、组件形态、DEX 特征字符串、签名指纹，给出风险评分与结论。\n"
                + "分析完全离线、不上传文件、不消耗流量。");
        desc.setTextSize(12);
        desc.setTextColor(0xFF6E6E6E);
        desc.setPadding(0, dp(6), 0, pad);
        root.addView(desc);

        Button pick = new Button(this);
        pick.setText("选择 APK 文件");
        pick.setBackgroundResource(R.drawable.bg_glass_button);
        pick.setTextColor(0xFFFFFFFF);
        pick.setAllCaps(false);
        pick.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT);
                i.addCategory(Intent.CATEGORY_OPENABLE);
                i.setType("*/*");
                i.putExtra("android.content.extra.SHOW_ADVANCED", true);
                try {
                    startActivityForResult(i, REQ_PICK_APK);
                } catch (Exception e) {
                    Toast.makeText(ApkAnalyzeActivity.this,
                            "没有可用的文件选择器：" + e.getMessage(), Toast.LENGTH_LONG).show();
                }
            }
        });
        root.addView(pick);

        statusText = new TextView(this);
        statusText.setTextSize(13);
        statusText.setTextColor(0xFF6E6E6E);
        statusText.setPadding(0, dp(10), 0, 0);
        root.addView(statusText);

        reportText = new TextView(this);
        reportText.setTextSize(12);
        reportText.setTextColor(0xFF212121);
        reportText.setTextIsSelectable(true);
        reportText.setTypeface(Typeface.MONOSPACE);
        reportText.setBackgroundResource(R.drawable.bg_glass_card);
        reportText.setPadding(dp(12), dp(12), dp(12), dp(12));
        LinearLayout.LayoutParams rlp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        rlp.topMargin = dp(12);
        reportText.setLayoutParams(rlp);
        root.addView(reportText);

        return scroll;
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode != REQ_PICK_APK || resultCode != RESULT_OK || data == null) return;
        Uri uri = data.getData();
        if (uri == null) return;
        statusText.setText("正在读取文件…");
        reportText.setText("");

        final Uri fUri = uri;
        final String name = displayName(uri);
        new Thread(new Runnable() {
            @Override
            public void run() {
                try {
                    File copy = new File(getCacheDir(), "analyze.apk");
                    InputStream in = getContentResolver().openInputStream(fUri);
                    FileOutputStream out = new FileOutputStream(copy);
                    byte[] buf = new byte[8192];
                    int n;
                    while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
                    in.close();
                    out.close();
                    final ApkAnalyzer.Report r = ApkAnalyzer.analyze(ApkAnalyzeActivity.this, copy);
                    if (name != null && !name.isEmpty()) r.fileName = name;
                    runOnUiThread(new Runnable() {
                        @Override
                        public void run() {
                            statusText.setText("本地拆包分析完成（离线）");
                            reportText.setText(r.toText());
                            Toast.makeText(ApkAnalyzeActivity.this,
                                    r.verdict, Toast.LENGTH_LONG).show();
                            Prefs.addLog(ApkAnalyzeActivity.this,
                                    "APK 分析：" + r.fileName + " → " + r.verdict);
                        }
                    });
                } catch (Exception e) {
                    final String msg = e.getMessage();
                    runOnUiThread(new Runnable() {
                        @Override
                        public void run() {
                            statusText.setText("读取/分析失败：" + msg);
                        }
                    });
                }
            }
        }).start();
    }

    private String displayName(Uri uri) {
        Cursor cur = null;
        try {
            cur = getContentResolver().query(uri, null, null, null, null);
            if (cur != null && cur.moveToFirst()) {
                int idx = cur.getColumnIndex(OpenableColumns.DISPLAY_NAME);
                if (idx >= 0) return cur.getString(idx);
            }
        } catch (Exception ignored) {
        } finally {
            if (cur != null) cur.close();
        }
        return null;
    }

    private int dp(int v) {
        return (int) (getResources().getDisplayMetrics().density * v);
    }
}
