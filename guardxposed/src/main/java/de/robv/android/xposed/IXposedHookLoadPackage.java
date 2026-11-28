package de.robv.android.xposed;

import de.robv.android.xposed.callbacks.XC_LoadPackage;

/**
 * 编译期占位接口。运行时由 Xposed/LSPosed 框架注入的同名类接管，
 * 应用内这份实现不会生效（BootClassLoader 优先）。
 */
public interface IXposedHookLoadPackage {
    void handleLoadPackage(XC_LoadPackage.LoadPackageParam lpparam) throws Throwable;
}
