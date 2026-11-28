# 疾风反病毒 release R8 规则
# 目标：保留反射/AIDL/跨进程类名加载所需的类，其余依赖交给 R8 裁剪。

# 业务代码：Manifest 组件、AIDL、反射、动态类名较多，整体保留
-keep class com.claire.guard.** { *; }

# 内置 Stellar 特权栈 / Shizuku / Dhizuku：存在 Class.forName、Binder、跨进程加载
-keep class roro.stellar.** { *; }
-keep class moe.shizuku.** { *; }
-keep class rikka.shizuku.** { *; }
-keep class com.rosan.dhizuku.** { *; }

# Binder / AIDL
-keep class * implements android.os.IInterface { *; }
-keep class * extends android.os.Binder { *; }
-keepclassmembers class * implements android.os.Parcelable {
    public static final ** CREATOR;
}

# 设备管理员 / 无障碍服务：部分 ROM 通过类名实例化
-keep class * extends android.app.admin.DeviceAdminReceiver { *; }
-keep class * extends android.accessibilityservice.AccessibilityService { *; }

# 隐藏 API 绕过（反射 IActivityManager 依赖）
-keep class org.lsposed.hiddenapibypass.** { *; }

# ML Kit 自带 consumer rules；这里只压掉可选依赖的缺失告警
-dontwarn com.google.mlkit.**
-dontwarn com.google.android.gms.**
-dontwarn org.bouncycastle.**
-dontwarn okhttp3.**
-dontwarn okio.**
-dontwarn javax.annotation.**

# Stellar / Shizuku 通过反射访问系统隐藏 API：编译期不存在，运行时由系统提供
-dontwarn android.**
-dontwarn com.android.internal.**
-dontwarn com.android.org.conscrypt.**
-dontwarn rikka.hidden.**
-dontwarn org.lsposed.hiddenapibypass.**
