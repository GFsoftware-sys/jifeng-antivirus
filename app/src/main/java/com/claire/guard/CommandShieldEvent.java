package com.claire.guard;

import java.util.ArrayList;
import java.util.List;

/**
 * 高危命令拦截的结构化事件。拦截引擎与 UI 完全解耦：引擎只产出本对象，
 * 紧急介入页面/通知/日志订阅渲染，互不持有引用。
 *
 * 纯 JVM 类型（零 android.* 依赖），可直接在桌面 JVM 上做引擎自测。
 *
 * 等级：HIGH=直接阻止并弹紧急介入页；MED=默认阻止+页面二次确认（可配置）；LOW=放行（仅计数）。
 * 威胁类别二选一：{@link #CAT_ENC} / {@link #CAT_PLAIN}；MED 事件同属编码类（解码为未知内容）。
 */
public class CommandShieldEvent {

    public static final String CAT_ENC = "高危加密命令";
    public static final String CAT_PLAIN = "高危未加密命令";
    public static final String CAT_SUSPICIOUS = "可疑编码命令"; // 仅用于页面徽章展示，JSON cat 字段仍二选一

    public static final String LEVEL_HIGH = "HIGH";
    public static final String LEVEL_MED = "MED";
    public static final String LEVEL_LOW = "LOW";

    public static final String ACTION_BLOCK = "BLOCK";
    public static final String ACTION_BLOCK_KILL = "BLOCK_KILL"; // 阻止并结束进程
    public static final String ACTION_ALLOW_ONCE = "ALLOW_ONCE"; // 本次放行（24h 豁免）
    public static final String ACTION_ALLOW = "ALLOW";
    public static final String ACTION_EXEMPT = "EXEMPT"; // 命中短期豁免表，不弹页仅记日志

    public long timeMillis;
    public String timeText;       // "MM-dd HH:mm:ss"
    public String pkg;            // 来源包名（未知时为空）
    public String appLabel;       // 来源应用名
    public int uid = -1;
    public String channel;        // hook / proc / accessibility / inline

    /** 威胁类别：CAT_ENC 或 CAT_PLAIN（二选一，随事件下发） */
    public String threatCategory = CAT_ENC;
    public String level = LEVEL_LOW;
    public String action = ACTION_ALLOW; // 引擎默认处置建议

    public String cmdRaw;         // 截断后的原始命令（≤4KB 保存）
    public final List<String> hitEncTypes = new ArrayList<>();   // 命中的编码痕迹：b64/hex/hexesc/url/oct/unicode/rot/decoder/aes-wrap
    public final List<String> hitPlainRules = new ArrayList<>(); // 命中的明文高危规则名
    public boolean pipeExec;      // 命中不落地管道直执行（curl|sh 等）
    public boolean scriptExecCombo; // 命中脚本执行器+下载/解码组合
    public boolean wrapperHit;    // 命中 sh -c/bash -c/su -c 解释器包装

    // 解码摘要
    public int decLayers;         // 实际解码层数（≤3）
    public String decMagic = "";  // PK/ELF/DEX/MZ/CLASS/SHEBANG/GZIP/未知
    public String decEntries = "";   // ZIP 归档危险条目名（逗号分隔）
    public String decScripts = "";   // 脚本定性命中的特征（逗号分隔）
    public long decSize;          // 解码后字节数
    public String decNote = "";   // 解码备注：benign-text/unknown-binary/fail/oversize/timeout

    /** 命令指纹：SHA-256(规范化命令) 前 16 hex，短期豁免表以此为准 */
    public String fingerprint = "";

    /** 一行 JSON 日志（结构化日志规范）。字段顺序稳定，手写转义避免第三方依赖。 */
    public String toJson() {
        StringBuilder sb = new StringBuilder(512);
        sb.append('{');
        j(sb, "t", timeText);
        sb.append(',');
        j(sb, "pkg", pkg == null ? "" : pkg);
        sb.append(',');
        sb.append("\"uid\":").append(uid);
        sb.append(',');
        j(sb, "ch", channel == null ? "" : channel);
        sb.append(',');
        j(sb, "cat", threatCategory);
        sb.append(',');
        j(sb, "cmd", cmdRaw == null ? "" : cmdRaw);
        sb.append(',');
        j(sb, "enc", join(hitEncTypes));
        sb.append(',');
        j(sb, "plain", join(hitPlainRules));
        sb.append(',');
        sb.append("\"dec\":{");
        j(sb, "magic", decMagic);
        sb.append(',');
        j(sb, "entries", decEntries);
        sb.append(',');
        j(sb, "scripts", decScripts);
        sb.append(',');
        sb.append("\"size\":").append(decSize);
        sb.append(',');
        j(sb, "note", decNote);
        sb.append('}');
        sb.append(',');
        j(sb, "level", level);
        sb.append(',');
        j(sb, "action", action);
        sb.append(',');
        j(sb, "fp", fingerprint);
        sb.append('}');
        return sb.toString();
    }

    private static void j(StringBuilder sb, String k, String v) {
        sb.append('"').append(k).append("\":\"");
        if (v != null) {
            for (int i = 0; i < v.length(); i++) {
                char c = v.charAt(i);
                if (c == '"' || c == '\\') sb.append('\\');
                if (c == '\n') { sb.append("\\n"); continue; }
                if (c == '\r') { sb.append("\\r"); continue; }
                if (c == '\t') { sb.append("\\t"); continue; }
                if (c < 0x20) continue; // 控制字符直接丢弃，保证一行 JSON
                sb.append(c);
            }
        }
        sb.append('"');
    }

    static String join(List<String> l) {
        if (l == null || l.isEmpty()) return "";
        StringBuilder sb = new StringBuilder();
        for (String s : l) {
            if (sb.length() > 0) sb.append(',');
            sb.append(s);
        }
        return sb.toString();
    }
}