package com.claire.guard;

import android.app.Activity;
import android.app.NotificationManager;
import android.content.ActivityNotFoundException;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.view.Gravity;
import android.view.View;
import android.view.Window;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;

/**
 * 主动防御弹窗。展示确诊/拦截结果与处置动作，
 * 并在确诊木马且 ADB 调试开启时警示母体可能经 ADB 注入。
 */
public class AlertActivity extends Activity {

    private String pkg;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        requestWindowFeature(Window.FEATURE_NO_TITLE);

        Intent intent = getIntent();
        String title = intent.getStringExtra("title");
        String message = intent.getStringExtra("message");
        pkg = intent.getStringExtra("pkg");
        if (title == null) title = "安全警报";

        // 弹窗已展示，撤掉 AlertHelper 的兜底通知
        getSystemService(NotificationManager.class).cancel(1002);

        if (pkg != null && !pkg.isEmpty()
                && MonitorEngine.isAdbEnabled(this)
                && message != null && message.contains("确诊")) {
            message += "\n\n⚠️ 检测到 USB/无线调试已开启。此类木马的母体正是通过 ADB shell 注入并遥控子病毒，"
                    + "建议立即关闭开发者选项中的调试开关。";
        }

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        int pad = (int) (getResources().getDisplayMetrics().density * 20);
        root.setPadding(pad, pad, pad, pad);

        TextView titleView = new TextView(this);
        titleView.setText(title);
        titleView.setTextSize(18);
        titleView.setTypeface(null, android.graphics.Typeface.BOLD);
        root.addView(titleView);

        TextView msgView = new TextView(this);
        msgView.setText(message == null ? "" : message);
        msgView.setTextSize(14);
        msgView.setPadding(0, pad / 2, 0, pad);
        root.addView(msgView);

        LinearLayout buttons = new LinearLayout(this);
        buttons.setOrientation(LinearLayout.HORIZONTAL);
        buttons.setGravity(Gravity.END);

        if (pkg != null && !pkg.isEmpty()) {
            Button uninstall = new Button(this);
            uninstall.setBackgroundResource(R.drawable.bg_glass_button);
            uninstall.setTextColor(0xFFFFFFFF);
            uninstall.setText("卸载该应用");
            uninstall.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    startActivity(new Intent(Intent.ACTION_DELETE, Uri.parse("package:" + pkg))
                            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
                    finish();
                }
            });
            buttons.addView(uninstall);

            Button details = new Button(this);
            details.setBackgroundResource(R.drawable.bg_glass_button);
            details.setTextColor(0xFFFFFFFF);
            details.setText("应用信息");
            details.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    try {
                        startActivity(new Intent(android.provider.Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                                Uri.parse("package:" + pkg)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
                    } catch (ActivityNotFoundException ignored) {
                    }
                    finish();
                }
            });
            buttons.addView(details);
        }

        Button ok = new Button(this);
        ok.setBackgroundResource(R.drawable.bg_glass_button);
        ok.setTextColor(0xFFFFFFFF);
        ok.setText("知道了");
        ok.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                finish();
            }
        });
        buttons.addView(ok);
        root.addView(buttons);

        setContentView(root);
    }
}
