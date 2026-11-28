package de.robv.android.xposed.callbacks;

/**
 * 编译期占位类：字段与 Xposed API 保持一致，运行时被框架真实类替换。
 */
public class XC_LoadPackage {

    public static class LoadPackageParam {
        public String packageName;
        public String processName;
        public ClassLoader classLoader;
        public boolean isFirstApplication;
    }
}
