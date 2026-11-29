package com.claire.guard;

import android.app.Activity;
import android.app.Application;
import android.os.Bundle;

import com.rosan.dhizuku.api.Dhizuku;

import roro.stellar.manager.StellarSettings;

public class GuiAppApplication extends Application {
    @Override
    public void onCreate() {
        super.onCreate();
        Dhizuku.init(this);
        // 插件开关跟随主程序：启动时把当前防护/扩展模式状态写给插件
        AxeronBridge.syncPluginConfig(this);
        // 进程管理需要反射 android.app.IActivityManager（隐藏类）：只豁免该接口，
        // 不放开其它 hidden API，避免扩大攻击面。
        // Conscrypt.exportKeyingMaterial 在 Android 11 的 hiddenapi 标记为 BLOCKED，
        // 无线调试配对（SPAKE2 密钥导出）直接调用会抛 NoSuchMethodError，需一并豁免。
        try {
            org.lsposed.hiddenapibypass.HiddenApiBypass.addHiddenApiExemptions(
                    "Landroid/app/IActivityManager;",
                    "Landroid/app/IActivityManager$Stub;",
                    "Landroid/app/IActivityManager$Stub$Proxy;",
                    "Lcom/android/org/conscrypt/");
        } catch (Throwable ignored) {
        }
        // 内置 Stellar 没有自带的 Application：这里补初始化（ADB 密钥库、
        // 无线调试配对端口等配置都存于 StellarSettings）
        StellarSettings.INSTANCE.initialize(this);
    }
}
