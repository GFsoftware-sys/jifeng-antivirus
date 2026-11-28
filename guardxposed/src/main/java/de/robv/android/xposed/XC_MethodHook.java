package de.robv.android.xposed;

import java.lang.reflect.Member;

/**
 * 编译期占位类：签名与 Xposed API 保持一致，运行时被框架真实类替换。
 */
public abstract class XC_MethodHook {

    protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
    }

    protected void afterHookedMethod(MethodHookParam param) throws Throwable {
    }

    public static class Unhook {
    }

    public static class MethodHookParam {
        public Member method;
        public Object thisObject;
        public Object[] args;
        public Throwable throwable;

        public Object getResult() {
            return null;
        }

        public void setResult(Object result) {
        }

        public void setThrowable(Throwable throwable) {
        }
    }
}
