package com.claire.guard;

import android.content.ComponentName;
import android.content.Context;
import android.content.ServiceConnection;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;

import com.rosan.dhizuku.api.Dhizuku;
import com.rosan.dhizuku.api.DhizukuUserServiceArgs;

import java.util.List;

/**
 * 冻结/解冻/删除客户端：把目标交给 FreezeUserService（运行在 Dhizuku 进程内，
 * Device Owner 身份）执行。回调统一在主线程，count=-1 表示失败（error 给出原因）。
 */
public final class FreezeClient {

    private static final long BIND_TIMEOUT_MS = 15000;
    /** Dhizuku 用户服务是单实例：并发绑定会把对方的连接顶掉，所有操作串行执行。 */
    private static final java.util.concurrent.atomic.AtomicBoolean BUSY =
            new java.util.concurrent.atomic.AtomicBoolean(false);

    public interface Callback {
        void onDone(int changed, String error);
    }

    /** 绑定成功后要执行的设备主人操作。 */
    private interface Op {
        int run(IBinder binder, ComponentName admin) throws Exception;
    }

    private FreezeClient() {
    }

    /**
     * @return true 表示请求已发起（结果经回调返回）；false 表示发起失败（回调已同步给出原因）
     */
    public static boolean setApplicationsHidden(Context c, final List<String> packages,
                                               final boolean hidden, final Callback cb) {
        return run(c, new Op() {
            @Override
            public int run(IBinder binder, ComponentName admin) throws Exception {
                return FreezeBridge.call(binder, admin, packages, hidden);
            }
        }, cb);
    }

    /** 设备主人强制删除（先解除防卸载封锁再卸载），结果 count=1 成功 / 0 失败。 */
    public static boolean uninstall(Context c, final String pkg, final Callback cb) {
        return run(c, new Op() {
            @Override
            public int run(IBinder binder, ComponentName admin) throws Exception {
                return FreezeBridge.uninstall(binder, admin, pkg) > 0 ? 1 : 0;
            }
        }, cb);
    }

    /** 设备主人防卸载封锁：count = 实际生效的包数量。 */
    public static boolean setUninstallBlocked(Context c, final List<String> packages,
                                              final boolean blocked, final Callback cb) {
        return run(c, new Op() {
            @Override
            public int run(IBinder binder, ComponentName admin) throws Exception {
                return FreezeBridge.setUninstallBlocked(binder, admin, packages, blocked);
            }
        }, cb);
    }

    /** 设备主人权限阻断（DENIED）：count = 实际生效的权限数量。 */
    public static boolean setPermissionGrantState(Context c, final String pkg,
                                                  final List<String> perms, final Callback cb) {
        return run(c, new Op() {
            @Override
            public int run(IBinder binder, ComponentName admin) throws Exception {
                return FreezeBridge.setPermissionGrantState(binder, admin, pkg, perms);
            }
        }, cb);
    }

    /** 设备主人激活指定设备管理员：count=1 成功 / 0 失败。 */
    public static boolean activateDeviceAdmin(Context c, final ComponentName target,
                                              final Callback cb) {
        return run(c, new Op() {
            @Override
            public int run(IBinder binder, ComponentName admin) throws Exception {
                return FreezeBridge.activateAdmin(binder, admin, target) > 0 ? 1 : 0;
            }
        }, cb);
    }

    private static boolean run(Context c, final Op op, final Callback cb) {
        final Context app = c.getApplicationContext();
        if (!MonitorEngine.isDhizukuReady(app)) {
            cb.onDone(-1, "Dhizuku 未授权");
            return false;
        }
        if (!BUSY.compareAndSet(false, true)) {
            // 不并发绑定：第二个操作会让第一个的 binder 提前失效，表现就是"随机失败"
            cb.onDone(-1, "Dhizuku 通道忙（已有操作进行中）");
            return false;
        }
        final ComponentName admin;
        try {
            admin = Dhizuku.getOwnerComponent(app);
        } catch (Exception e) {
            BUSY.set(false);
            cb.onDone(-1, "获取 Dhizuku 设备主人组件失败：" + e.getMessage());
            return false;
        }
        final Handler main = new Handler(Looper.getMainLooper());
        final boolean[] done = {false};
        final ServiceConnection[] holder = new ServiceConnection[1];

        ServiceConnection conn = new ServiceConnection() {
            @Override
            public void onServiceConnected(ComponentName name, IBinder binder) {
                if (done[0]) return;
                done[0] = true;
                int count = -1;
                String error = null;
                try {
                    count = op.run(binder, admin);
                } catch (Exception e) {
                    error = e.getMessage();
                }
                try {
                    Dhizuku.unbindUserService(holder[0]);
                } catch (Exception ignored) {
                }
                BUSY.set(false);
                final int fCount = count;
                final String fError = error;
                main.post(new Runnable() {
                    @Override
                    public void run() {
                        cb.onDone(fCount, fError);
                    }
                });
            }

            @Override
            public void onServiceDisconnected(ComponentName name) {
            }
        };
        holder[0] = conn;

        boolean bound;
        try {
            DhizukuUserServiceArgs args = new DhizukuUserServiceArgs(
                    new ComponentName(app, FreezeUserService.class));
            bound = Dhizuku.bindUserService(args, conn);
        } catch (Exception e) {
            BUSY.set(false);
            if (!done[0]) {
                done[0] = true;
                cb.onDone(-1, e.getMessage());
            }
            return false;
        }
        if (!bound) {
            BUSY.set(false);
            if (!done[0]) {
                done[0] = true;
                cb.onDone(-1, "Dhizuku 用户服务绑定失败");
            }
            return false;
        }
        main.postDelayed(new Runnable() {
            @Override
            public void run() {
                if (done[0]) return;
                done[0] = true;
                try {
                    Dhizuku.unbindUserService(holder[0]);
                } catch (Exception ignored) {
                }
                BUSY.set(false);
                cb.onDone(-1, "绑定 Dhizuku 用户服务超时");
            }
        }, BIND_TIMEOUT_MS);
        return true;
    }
}
