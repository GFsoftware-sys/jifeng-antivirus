package com.claire.guard;

import android.app.Activity;
import android.os.Build;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowInsets;

/**
 * 系统栏安全区适配。
 *
 * targetSdk 35+ 会强制 edge-to-edge：内容默认绘制到状态栏与导航栏下方，
 * 在不同 ROM / 刘海屏 / 手势导航上容易顶到系统栏。这里统一给内容根视图
 * 叠加 systemBars + displayCutout 的 padding，让布局随屏幕自适应。
 */
public final class UiInsets {

    private UiInsets() {
    }

    public static void apply(Activity activity) {
        if (activity == null) return;
        ViewGroup content = (ViewGroup) activity.findViewById(android.R.id.content);
        if (content == null || content.getChildCount() == 0) return;
        final View root = content.getChildAt(0);
        if (root == null) return;

        final int baseLeft = root.getPaddingLeft();
        final int baseTop = root.getPaddingTop();
        final int baseRight = root.getPaddingRight();
        final int baseBottom = root.getPaddingBottom();

        root.setOnApplyWindowInsetsListener(new View.OnApplyWindowInsetsListener() {
            @Override
            public WindowInsets onApplyWindowInsets(View v, WindowInsets insets) {
                int left = baseLeft;
                int top = baseTop;
                int right = baseRight;
                int bottom = baseBottom;
                if (Build.VERSION.SDK_INT >= 30) {
                    android.graphics.Insets bars = insets.getInsets(
                            WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout());
                    left += bars.left;
                    top += bars.top;
                    right += bars.right;
                    bottom += bars.bottom;
                } else {
                    left += insets.getSystemWindowInsetLeft();
                    top += insets.getSystemWindowInsetTop();
                    right += insets.getSystemWindowInsetRight();
                    bottom += insets.getSystemWindowInsetBottom();
                }
                v.setPadding(left, top + Math.round(10 * v.getResources().getDisplayMetrics().density),
                        right, bottom);
                return insets;
            }
        });
        root.requestApplyInsets();
    }
}
