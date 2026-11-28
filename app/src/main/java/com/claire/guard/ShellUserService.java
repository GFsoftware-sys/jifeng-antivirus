package com.claire.guard;

import android.app.Service;
import android.content.Intent;
import android.os.Binder;
import android.os.IBinder;
import android.os.Parcel;
import android.os.RemoteException;

import java.io.BufferedReader;
import java.io.InputStreamReader;

/**
 * Shizuku 用户服务：运行在 Shizuku 进程内（Shizuku 经 adb/无线调试启动时为 shell 身份），
 * 以 shell 身份执行普通应用无法执行的 pm/am 命令。
 *
 * 两条指令通道（手写 Binder，协议同 FreezeBridge）：
 *   FIRST_CALL_TRANSACTION  exec：执行一条 shell 命令并返回输出；
 *   SECOND_CALL_TRANSACTION watchdog：启停"检测进程看门狗"——shell 侧驻留线程，
 *     周期性用 pidof 检查疾风主进程是否存活，被病毒杀死时用 am 重新拉起
 *     （普通应用做不到这一点：自身进程死了就无法自救）。
 */
public class ShellUserService extends Service {

    static final String DESCRIPTOR = "com.claire.guard.ShellUserService";
    /** 执行 shell 命令事务码。 */
    static final int TX_EXEC = Binder.FIRST_CALL_TRANSACTION;
    /** 启停 shell 侧看门狗事务码。 */
    static final int TX_WATCHDOG = Binder.FIRST_CALL_TRANSACTION + 1;

    private final IBinder binder = new Binder() {
        @Override
        protected boolean onTransact(int code, Parcel data, Parcel reply, int flags)
                throws RemoteException {
            if (code == TX_EXEC) {
                data.enforceInterface(DESCRIPTOR);
                String cmd = data.readString();
                String out = exec(cmd);
                reply.writeNoException();
                reply.writeString(out);
                return true;
            }
            if (code == TX_WATCHDOG) {
                data.enforceInterface(DESCRIPTOR);
                String pkg = data.readString();
                String component = data.readString();
                boolean start = data.readInt() != 0;
                if (start) startWatchdog(pkg, component);
                else stopWatchdog();
                reply.writeNoException();
                reply.writeInt(1);
                return true;
            }
            return super.onTransact(code, data, reply, flags);
        }
    };

    private static String exec(String cmd) {
        if (cmd == null || cmd.isEmpty()) return "";
        try {
            Process p = Runtime.getRuntime().exec(new String[]{"sh", "-c", cmd});
            StringBuilder sb = new StringBuilder();
            BufferedReader br = new BufferedReader(new InputStreamReader(p.getInputStream()));
            String line;
            while ((line = br.readLine()) != null) sb.append(line).append('\n');
            BufferedReader er = new BufferedReader(new InputStreamReader(p.getErrorStream()));
            while ((line = er.readLine()) != null) sb.append(line).append('\n');
            p.waitFor();
            return sb.toString().trim();
        } catch (Exception e) {
            return "";
        }
    }

    // ---------- 检测进程看门狗（shell 侧驻留） ----------

    private static volatile Thread watchdog;
    private static volatile boolean watchdogRunning;

    private static synchronized void startWatchdog(final String pkg, final String component) {
        if (pkg == null || pkg.isEmpty() || component == null || component.isEmpty()) return;
        if (watchdogRunning) return; // 幂等：已在跑就不重复起线程
        watchdogRunning = true;
        watchdog = new Thread(new Runnable() {
            @Override
            public void run() {
                int miss = 0;
                while (watchdogRunning) {
                    try {
                        // 自愈（运行在 Shizuku 进程内，病毒杀不掉这段逻辑）：
                        // 病毒有 shell 权限时会 pm disable 疾风整个包或其无障碍组件，
                        // 或把疾风从 enabled_accessibility_services 里删掉，导致系统设置页
                        // 显示"此服务出现故障"。这里每 5 秒恢复一次包、组件与设置项。
                        ensureGuardAlive(pkg);
                        String pid = exec("pidof " + pkg);
                        boolean alive = pid != null && !pid.trim().isEmpty();
                        if (!alive) {
                            miss++;
                            // 连续两次确认死亡才拉起，避免 pidof 瞬时抖动导致重复启动
                            if (miss >= 2) {
                                String out = exec("am start-foreground-service -n " + component);
                                // 个别 ROM/后台限制会拒绝 FGS 启动，退回普通 start-service
                                if (out == null || out.trim().isEmpty()
                                        || out.contains("Error") || out.contains("Exception")) {
                                    exec("am start-service -n " + component);
                                }
                                miss = 0;
                            }
                        } else {
                            miss = 0;
                        }
                        Thread.sleep(5000);
                    } catch (InterruptedException e) {
                        return;
                    } catch (Throwable ignored) {
                    }
                }
            }
        }, "guard-shell-watchdog");
        watchdog.setDaemon(true);
        watchdog.start();
    }

    /** 恢复疾风的包/无障碍组件状态，并把无障碍服务补回启用列表。 */
    private static void ensureGuardAlive(String pkg) {
        String a11y = pkg + "/" + pkg + ".AutoGrantService";
        exec("pm enable --user 0 " + pkg);
        exec("pm enable --user 0 " + a11y);
        // HyperOS 3 会把无障碍列表写入判定为异常修改并关闭服务；只恢复组件，
        // 不再写 settings，避免看门狗把疾风自己的无障碍“保死”。
        if (DeviceCompat.isHyperOs3()) return;
        String cur = exec("settings get secure enabled_accessibility_services");
        if (cur == null) return;
        cur = cur.trim();
        if ("null".equals(cur)) cur = "";
        for (String item : cur.split(":")) {
            if (item.isEmpty()) continue;
            int slash = item.indexOf('/');
            String owner = slash > 0 ? item.substring(0, slash) : item;
            if (owner.equals(pkg)) return; // 疾风的无障碍仍在列表中
        }
        exec("settings put secure enabled_accessibility_services "
                + (cur.isEmpty() ? a11y : cur + ":" + a11y));
        exec("settings put secure accessibility_enabled 1");
    }

    private static synchronized void stopWatchdog() {
        watchdogRunning = false;
        if (watchdog != null) watchdog.interrupt();
        watchdog = null;
    }

    @Override
    public IBinder onBind(Intent intent) {
        return binder;
    }

    @Override
    public void onDestroy() {
        stopWatchdog();
        super.onDestroy();
    }
}
