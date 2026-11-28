package com.claire.guard;

import android.content.ComponentName;
import android.os.Binder;
import android.os.IBinder;
import android.os.Parcel;
import android.os.RemoteException;

import java.util.ArrayList;
import java.util.List;

/**
 * 冻结通道协议（手写 Binder，替代 AIDL）。
 *
 * 为什么不用 AIDL：AGP 8.x 的 AidlCompile 在含非 ASCII 字符的项目路径下有编码 bug
 * （aidl.exe 以系统码页 GBK 写依赖清单，Gradle 按 UTF-8 读取 → MalformedInputException）。
 * 客户端与服务端同属本 APK（服务类被 Dhizuku 加载到其进程内），协议自有版本，
 * 用原生 Binder + Parcel 即可，无跨应用兼容性负担。
 *
 * 协议（单条命令 FIRST_CALL_TRANSACTION）：
 *   请求：InterfaceToken + ComponentName(admin) + List<String>(packages) + int(hidden)
 *   响应：exception + int(实际变更成功的数量)
 */
public final class FreezeBridge {

    private static final String DESCRIPTOR = "com.claire.guard.FreezeBridge";
    /** 冻结/解冻事务码。 */
    static final int TX_HIDDEN = Binder.FIRST_CALL_TRANSACTION;
    /** 设备主人强制删除事务码。 */
    static final int TX_UNINSTALL = Binder.FIRST_CALL_TRANSACTION + 1;
    /** 设备主人防卸载封锁（禁止/允许卸载指定包）。 */
    static final int TX_UNINSTALL_BLOCK = Binder.FIRST_CALL_TRANSACTION + 2;
    /** 设备主人权限阻断（把指定运行时权限置为拒绝）。 */
    static final int TX_PERMISSION_STATE = Binder.FIRST_CALL_TRANSACTION + 3;
    /** 设备主人激活指定设备管理员（补回疾风自己的防卸载管理员）。 */
    static final int TX_ACTIVATE_ADMIN = Binder.FIRST_CALL_TRANSACTION + 4;

    private FreezeBridge() {
    }

    /** 服务端：在 Dhizuku（Device Owner）进程内创建执行器。 */
    public static IBinder newServer(final Executor executor) {
        return new Binder() {
            @Override
            protected boolean onTransact(int code, Parcel data, Parcel reply, int flags)
                    throws RemoteException {
                if (code == TX_HIDDEN) {
                    data.enforceInterface(DESCRIPTOR);
                    ComponentName admin = data.readTypedObject(ComponentName.CREATOR);
                    int n = data.readInt();
                    List<String> packages = new ArrayList<>(Math.max(0, n));
                    for (int i = 0; i < n; i++) packages.add(data.readString());
                    boolean hidden = data.readInt() != 0;

                    int count = executor.setApplicationsHidden(admin, packages, hidden);

                    reply.writeNoException();
                    reply.writeInt(count);
                    return true;
                }
                if (code == TX_UNINSTALL) {
                    // 设备主人强制删除（uninstallPackageWithActiveAdmins 只有 DO 进程能调用）
                    data.enforceInterface(DESCRIPTOR);
                    ComponentName admin = data.readTypedObject(ComponentName.CREATOR);
                    String pkg = data.readString();
                    boolean ok = executor.uninstallPackage(admin, pkg);
                    reply.writeNoException();
                    reply.writeInt(ok ? 1 : 0);
                    return true;
                }
                if (code == TX_UNINSTALL_BLOCK) {
                    // 设备主人防卸载封锁：setUninstallBlocked（设备主人对任意包生效）
                    data.enforceInterface(DESCRIPTOR);
                    ComponentName admin = data.readTypedObject(ComponentName.CREATOR);
                    int n = data.readInt();
                    List<String> packages = new ArrayList<>(Math.max(0, n));
                    for (int i = 0; i < n; i++) packages.add(data.readString());
                    boolean blocked = data.readInt() != 0;
                    int count = executor.setUninstallBlocked(admin, packages, blocked);
                    reply.writeNoException();
                    reply.writeInt(count);
                    return true;
                }
                if (code == TX_PERMISSION_STATE) {
                    // 设备主人权限阻断：setPermissionGrantState(DENIED) 对运行时危险权限生效
                    data.enforceInterface(DESCRIPTOR);
                    ComponentName admin = data.readTypedObject(ComponentName.CREATOR);
                    String pkg = data.readString();
                    int n = data.readInt();
                    List<String> perms = new ArrayList<>(Math.max(0, n));
                    for (int i = 0; i < n; i++) perms.add(data.readString());
                    int count = executor.setPermissionGrantState(admin, pkg, perms);
                    reply.writeNoException();
                    reply.writeInt(count);
                    return true;
                }
                if (code == TX_ACTIVATE_ADMIN) {
                    // 设备主人激活管理员：把疾风自己的 ShieldAdminReceiver 补回激活态
                    data.enforceInterface(DESCRIPTOR);
                    ComponentName admin = data.readTypedObject(ComponentName.CREATOR);
                    ComponentName target = data.readTypedObject(ComponentName.CREATOR);
                    boolean ok = executor.activateAdmin(admin, target);
                    reply.writeNoException();
                    reply.writeInt(ok ? 1 : 0);
                    return true;
                }
                return super.onTransact(code, data, reply, flags);
            }
        };
    }

    /** 客户端：经 Binder 代理发起冻结/解冻，返回实际变更数量。 */
    public static int call(IBinder binder, ComponentName admin, List<String> packages,
                           boolean hidden) throws RemoteException {
        Parcel data = Parcel.obtain();
        Parcel reply = Parcel.obtain();
        try {
            data.writeInterfaceToken(DESCRIPTOR);
            data.writeTypedObject(admin, 0);
            data.writeInt(packages == null ? 0 : packages.size());
            if (packages != null) {
                for (String p : packages) data.writeString(p);
            }
            data.writeInt(hidden ? 1 : 0);
            binder.transact(Binder.FIRST_CALL_TRANSACTION, data, reply, 0);
            reply.readException();
            return reply.readInt();
        } finally {
            data.recycle();
            reply.recycle();
        }
    }

    /** 客户端：经 Binder 代理发起设备主人强制删除，返回 1 成功 / 0 失败。 */
    public static int uninstall(IBinder binder, ComponentName admin, String pkg)
            throws RemoteException {
        Parcel data = Parcel.obtain();
        Parcel reply = Parcel.obtain();
        try {
            data.writeInterfaceToken(DESCRIPTOR);
            data.writeTypedObject(admin, 0);
            data.writeString(pkg);
            binder.transact(TX_UNINSTALL, data, reply, 0);
            reply.readException();
            return reply.readInt();
        } finally {
            data.recycle();
            reply.recycle();
        }
    }

    /** 客户端：设备主人防卸载封锁，返回实际生效的包数量。 */
    public static int setUninstallBlocked(IBinder binder, ComponentName admin,
                                         List<String> packages, boolean blocked)
            throws RemoteException {
        Parcel data = Parcel.obtain();
        Parcel reply = Parcel.obtain();
        try {
            data.writeInterfaceToken(DESCRIPTOR);
            data.writeTypedObject(admin, 0);
            data.writeInt(packages == null ? 0 : packages.size());
            if (packages != null) {
                for (String p : packages) data.writeString(p);
            }
            data.writeInt(blocked ? 1 : 0);
            binder.transact(TX_UNINSTALL_BLOCK, data, reply, 0);
            reply.readException();
            return reply.readInt();
        } finally {
            data.recycle();
            reply.recycle();
        }
    }

    /** 客户端：设备主人阻断权限（置为拒绝），返回实际生效的权限数量。 */
    public static int setPermissionGrantState(IBinder binder, ComponentName admin,
                                             String pkg, List<String> perms)
            throws RemoteException {
        Parcel data = Parcel.obtain();
        Parcel reply = Parcel.obtain();
        try {
            data.writeInterfaceToken(DESCRIPTOR);
            data.writeTypedObject(admin, 0);
            data.writeString(pkg);
            data.writeInt(perms == null ? 0 : perms.size());
            if (perms != null) {
                for (String p : perms) data.writeString(p);
            }
            binder.transact(TX_PERMISSION_STATE, data, reply, 0);
            reply.readException();
            return reply.readInt();
        } finally {
            data.recycle();
            reply.recycle();
        }
    }

    /** 客户端：设备主人激活指定设备管理员，返回 1 成功 / 0 失败。 */
    public static int activateAdmin(IBinder binder, ComponentName admin, ComponentName target)
            throws RemoteException {
        Parcel data = Parcel.obtain();
        Parcel reply = Parcel.obtain();
        try {
            data.writeInterfaceToken(DESCRIPTOR);
            data.writeTypedObject(admin, 0);
            data.writeTypedObject(target, 0);
            binder.transact(TX_ACTIVATE_ADMIN, data, reply, 0);
            reply.readException();
            return reply.readInt();
        } finally {
            data.recycle();
            reply.recycle();
        }
    }

    /** 设备主人动作的实际执行体（由 FreezeUserService 提供，运行在 Device Owner 进程）。 */
    public interface Executor {
        int setApplicationsHidden(ComponentName admin, List<String> packages, boolean hidden);

        /** 设备主人身份强制删除（会连带移除该包的管理员组件）。 */
        boolean uninstallPackage(ComponentName admin, String pkg);

        /** 设备主人防卸载封锁（setUninstallBlocked）。 */
        int setUninstallBlocked(ComponentName admin, List<String> packages, boolean blocked);

        /** 设备主人权限阻断（setPermissionGrantState → DENIED）。 */
        int setPermissionGrantState(ComponentName admin, String pkg, List<String> perms);

        /** 设备主人激活指定设备管理员（补回疾风自己的防卸载管理员）。 */
        boolean activateAdmin(ComponentName admin, ComponentName target);
    }
}
