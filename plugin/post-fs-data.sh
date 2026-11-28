#!/system/bin/sh
# 疾风防护增强 · 开机早期恢复（40 秒内必须结束）
MODDIR=${0%/*}
[ -f "$MODDIR/disable" ] && exit 0
/system/bin/sh "$MODDIR/guard.sh" >/dev/null 2>&1
exit 0
