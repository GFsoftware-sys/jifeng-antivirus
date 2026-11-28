#!/system/bin/sh
# inotifyd 回调：$1=事件 $2=目录 $3=文件名
BASE=/sdcard/Android/media/com.claire.guard/jifeng
echo "$1 $2/$3" >> "$BASE/honey.log" 2>/dev/null
echo "$1" > "$BASE/.honey_hit" 2>/dev/null
exit 0
