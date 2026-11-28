#!/system/bin/sh
# 疾风防护增强 · 常驻守护入口（AxManager service.sh）
MODDIR=${0%/*}
[ -f "$MODDIR/disable" ] && exit 0
BASE=/sdcard/Android/media/com.claire.guard/jifeng
CONF="$BASE/plugin.conf"

# 文件蜜罐：busybox inotifyd 监听常见勒索目标目录
BB="$AXERONDIR/bin/busybox"
if [ -x "$BB" ]; then
    $BB inotifyd "$MODDIR/honey.sh" /sdcard/DCIM /sdcard/Documents /sdcard/Download >/dev/null 2>&1 &
fi

# 近实时打断：native 高频轮询（20ms）；二进制不可用时回退 shell 版
ARCH=$(/system/bin/uname -m 2>/dev/null)
BIN=""
case "$ARCH" in
    aarch64) BIN="$MODDIR/shellwatch_arm64" ;;
    armv7l|armv8l|arm) BIN="$MODDIR/shellwatch_arm" ;;
    x86_64) BIN="$MODDIR/shellwatch_x86_64" ;;
    i686|i386|x86) BIN="$MODDIR/shellwatch_x86" ;;
esac

start_watch() {
    if [ -n "$BIN" ] && [ -f "$BIN" ]; then
        /system/bin/chmod 755 "$BIN" 2>/dev/null
        "$BIN" >/dev/null 2>&1 &
    else
        /system/bin/sh "$MODDIR/shellwatch.sh" >/dev/null 2>&1 &
    fi
    SW_PID=$!
}

(
    sleep 20
    SW_PID=""
    while true; do
        # 跟随主程序：enabled=0 时停掉命令拦截，只保留显式命令通道
        ENABLED=1
        [ -f "$CONF" ] && . "$CONF"
        if [ "$ENABLED" = "1" ]; then
            if [ -z "$SW_PID" ] || ! /system/bin/kill -0 "$SW_PID" 2>/dev/null; then
                start_watch
            fi
        else
            if [ -n "$SW_PID" ]; then
                /system/bin/kill "$SW_PID" 2>/dev/null
                SW_PID=""
            fi
        fi
        /system/bin/sh "$MODDIR/guard.sh" >/dev/null 2>&1
        sleep 5
    done
) &
exit 0
