package com.claire.guard.xposed;

import java.lang.reflect.Member;
import java.lang.reflect.Method;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

/**
 * 疾风扩展模块入口：只作用于系统框架（android），
 * 在 PackageManagerService 层拦截对受保护应用的卸载、禁用、挂起与冻结。
 */
public class HookEntry implements IXposedHookLoadPackage {

    private static final String TAG = "[jifeng-xposed] ";

    /** 与主 App 的 SystemAppGuard 保持一致，另外把疾风自身也纳入保护。 */
    private static final Set<String> PROTECTED = new HashSet<>(Arrays.asList(
            "com.claire.guard",
            "com.android.settings",
            "com.android.systemui",
            "com.android.packageinstaller",
            "com.google.android.packageinstaller",
            "com.android.permissioncontroller",
            "com.google.android.permissioncontroller",
            "com.android.launcher3",
            "com.google.android.apps.nexuslauncher",
            "com.android.documentsui",
            "com.android.providers.media.module",
            "com.android.providers.downloads"
    ));

    private static final String PMS = "com.android.server.pm.PackageManagerService";

    @Override
    public void handleLoadPackage(XC_LoadPackage.LoadPackageParam lpparam) {
        if (lpparam == null || !"android".equals(lpparam.packageName)) return;
        if (lpparam.classLoader == null) return;

        log("loaded in system framework");

        Class<?> cls;
        try {
            cls = Class.forName(PMS, false, lpparam.classLoader);
        } catch (Throwable t) {
            log("PackageManagerService not found: " + t);
            return;
        }

        XC_MethodHook callback = new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) {
                try {
                    Object[] args = param.args;
                    String method = param.method == null ? "" : param.method.getName();

                    // 允许“启用”操作，只拦截禁用/删除/挂起/冻结
                    if ("setEnabledSetting".equals(method)
                            && args != null && args.length > 1
                            && args[1] instanceof Integer
                            && ((Integer) args[1]) == 1) {
                        return;
                    }

                    String pkg = extractPackage(args);
                    if (pkg == null || !PROTECTED.contains(pkg)) return;

                    block(param);
                    log("blocked " + method + " -> " + pkg);
                } catch (Throwable ignored) {
                }
            }
        };

        hookAll(cls, callback,
                "deletePackageX",
                "deletePackageVersioned",
                "setEnabledSetting",
                "setPackagesSuspendedAsUser",
                "freezePackage");
    }

    private static void hookAll(Class<?> cls, XC_MethodHook callback, String... methods) {
        for (String name : methods) {
            try {
                XposedBridge.hookAllMethods(cls, name, callback);
            } catch (Throwable t) {
                log("hook " + name + " failed: " + t);
            }
        }
    }

    /** 从参数里找出目标包名（支持 String、String[]、VersionedPackage）。 */
    private static String extractPackage(Object[] args) {
        if (args == null) return null;
        for (Object arg : args) {
            if (arg instanceof String) {
                String s = (String) arg;
                if (s.indexOf('.') > 0 && !s.startsWith("android.permission")) return s;
            } else if (arg instanceof String[]) {
                for (String s : (String[]) arg) {
                    if (s != null && PROTECTED.contains(s)) return s;
                }
            } else if (arg != null) {
                String name = arg.getClass().getName();
                if (name.endsWith("VersionedPackage")) {
                    try {
                        Object pkg = arg.getClass().getMethod("getPackageName").invoke(arg);
                        if (pkg instanceof String) return (String) pkg;
                    } catch (Throwable ignored) {
                    }
                }
            }
        }
        return null;
    }

    /** 按返回值类型给出“失败”结果，避免框架继续执行原动作。 */
    private static void block(XC_MethodHook.MethodHookParam param) {
        Class<?> ret = null;
        Member member = param.method;
        if (member instanceof Method) {
            ret = ((Method) member).getReturnType();
        }
        if (ret == int.class) {
            param.setResult(1);
        } else if (ret == boolean.class) {
            param.setResult(false);
        } else if (ret == long.class) {
            param.setResult(0L);
        } else {
            param.setResult(null);
        }
    }

    private static void log(String msg) {
        try {
            XposedBridge.log(TAG + msg);
        } catch (Throwable ignored) {
        }
    }
}
