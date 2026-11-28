package com.claire.guard;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.Signature;
import android.content.pm.SigningInfo;
import android.os.Build;

import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.Iterator;
import java.util.List;

/**
 * 签名基线：记录每个应用首次见到时的签名证书指纹。
 *
 * <p>后续更新/重装若签名变化，视为疑似重打包或被替换，由安装监听升级为
 * 高风险并走处置。基线存储在应用私有目录，不上传、不联网。</p>
 *
 * <p>系统应用（含系统应用更新）不参与：ROM OTA 可能合法换签，避免误报。</p>
 */
public final class SignatureBaseline {

    private static final String FILE_NAME = "signature_baseline.json";
    /** 基线条目上限，超出按最后出现时间淘汰，防止 JSON 无限膨胀。 */
    private static final int MAX_ENTRIES = 2000;

    private static final Object LOCK = new Object();
    private static JSONObject store;
    private static Context app;

    public static final class Result {
        public final boolean firstSeen;
        public final boolean changed;
        public final String oldSigner;
        public final String newSigner;
        public final int oldVersion;
        public final int newVersion;

        Result(boolean firstSeen, boolean changed, String oldSigner, String newSigner,
               int oldVersion, int newVersion) {
            this.firstSeen = firstSeen;
            this.changed = changed;
            this.oldSigner = oldSigner;
            this.newSigner = newSigner;
            this.oldVersion = oldVersion;
            this.newVersion = newVersion;
        }

        public static final Result NONE = new Result(false, false, "", "", 0, 0);
    }

    private SignatureBaseline() {
    }

    /**
     * 核对一个已安装应用的签名。
     *
     * <p>首次见到：记录基线并返回 firstSeen；签名变化：更新基线并返回 changed。
     * 系统应用、取不到签名时返回 NONE。</p>
     */
    public static Result check(Context c, PackageInfo pi) {
        if (c == null || pi == null || pi.applicationInfo == null) return Result.NONE;
        ApplicationInfo ai = pi.applicationInfo;
        if ((ai.flags & (ApplicationInfo.FLAG_SYSTEM
                | ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)) != 0) {
            return Result.NONE;
        }
        String signer = signerOf(pi);
        if (signer.isEmpty()) return Result.NONE;

        synchronized (LOCK) {
            ensureLoaded(c);
            JSONObject entry = store.optJSONObject(pi.packageName);
            long now = System.currentTimeMillis();
            if (entry == null) {
                put(pi.packageName, signer, pi.versionCode, now);
                trimAndSave();
                return new Result(true, false, "", signer, 0, pi.versionCode);
            }
            String old = entry.optString("s", "");
            int oldVersion = entry.optInt("v", 0);
            if (!old.equals(signer)) {
                put(pi.packageName, signer, pi.versionCode, now);
                trimAndSave();
                return new Result(false, true, old, signer, oldVersion, pi.versionCode);
            }
            if (oldVersion != pi.versionCode) {
                put(pi.packageName, signer, pi.versionCode, now);
                trimAndSave();
            }
            return new Result(false, false, old, signer, oldVersion, pi.versionCode);
        }
    }

    /** 卸载应用后清理基线（可选，当前主要由条目上限兜底）。 */
    public static void remove(Context c, String pkg) {
        if (c == null || pkg == null || pkg.isEmpty()) return;
        synchronized (LOCK) {
            ensureLoaded(c);
            if (store.remove(pkg) != null) save();
        }
    }

    /**
     * 取应用的签名指纹：多签名排序后以逗号拼接。
     * API 28+ 优先用 SigningInfo（能拿到多签名/历史），低版本回退 signatures。
     */
    public static String signerOf(PackageInfo pi) {
        if (pi == null) return "";
        List<String> hashes = new ArrayList<>();
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && pi.signingInfo != null) {
                SigningInfo si = pi.signingInfo;
                Signature[] sigs = si.hasMultipleSigners()
                        ? si.getApkContentsSigners()
                        : si.getSigningCertificateHistory();
                if (sigs != null) {
                    for (Signature s : sigs) {
                        if (s != null) hashes.add(sha256(s.toByteArray()));
                    }
                }
            } else if (pi.signatures != null) {
                for (Signature s : pi.signatures) {
                    if (s != null) hashes.add(sha256(s.toByteArray()));
                }
            }
        } catch (Throwable ignored) {
        }
        if (hashes.isEmpty()) return "";
        Collections.sort(hashes);
        StringBuilder sb = new StringBuilder();
        for (String h : hashes) {
            if (sb.length() > 0) sb.append(',');
            sb.append(h);
        }
        return sb.toString();
    }

    /** 日志用短指纹：多签名只取第一个的前 10 位。 */
    public static String shortHash(String signer) {
        if (signer == null || signer.isEmpty()) return "";
        int comma = signer.indexOf(',');
        String first = comma < 0 ? signer : signer.substring(0, comma);
        return first.length() > 10 ? first.substring(0, 10) : first;
    }

    // ---------- 存储 ----------

    private static void ensureLoaded(Context c) {
        if (store != null) return;
        app = c.getApplicationContext();
        store = new JSONObject();
        File f = new File(app.getFilesDir(), FILE_NAME);
        if (!f.isFile()) return;
        try (FileInputStream in = new FileInputStream(f)) {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            int n;
            while ((n = in.read(buf)) > 0) bos.write(buf, 0, n);
            store = new JSONObject(new String(bos.toByteArray(), StandardCharsets.UTF_8));
        } catch (Throwable t) {
            store = new JSONObject();
        }
    }

    private static void put(String pkg, String signer, int versionCode, long now) {
        try {
            JSONObject o = new JSONObject();
            o.put("s", signer);
            o.put("v", versionCode);
            o.put("t", now);
            store.put(pkg, o);
        } catch (Throwable ignored) {
        }
    }

    private static void trimAndSave() {
        try {
            if (store.length() > MAX_ENTRIES) {
                List<String> keys = new ArrayList<>();
                Iterator<String> it = store.keys();
                while (it.hasNext()) keys.add(it.next());
                Collections.sort(keys, new Comparator<String>() {
                    @Override
                    public int compare(String a, String b) {
                        JSONObject oa = store.optJSONObject(a);
                        JSONObject ob = store.optJSONObject(b);
                        long ta = oa == null ? 0 : oa.optLong("t", 0);
                        long tb = ob == null ? 0 : ob.optLong("t", 0);
                        return Long.compare(ta, tb);
                    }
                });
                int remove = keys.size() - MAX_ENTRIES;
                for (int i = 0; i < remove; i++) store.remove(keys.get(i));
            }
        } catch (Throwable ignored) {
        }
        save();
    }

    private static void save() {
        if (app == null || store == null) return;
        File f = new File(app.getFilesDir(), FILE_NAME);
        File tmp = new File(f.getAbsolutePath() + ".tmp");
        try (FileOutputStream out = new FileOutputStream(tmp)) {
            out.write(store.toString().getBytes(StandardCharsets.UTF_8));
            out.flush();
            out.getFD().sync();
        } catch (Throwable t) {
            return;
        }
        if (!tmp.renameTo(f)) {
            // 某些文件系统不支持覆盖 rename：先删再改名
            //noinspection ResultOfMethodCallIgnored
            f.delete();
            //noinspection ResultOfMethodCallIgnored
            tmp.renameTo(f);
        }
    }

    private static String sha256(byte[] data) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(data);
            StringBuilder sb = new StringBuilder(digest.length * 2);
            for (byte b : digest) {
                sb.append(Character.forDigit((b >> 4) & 0xF, 16));
                sb.append(Character.forDigit(b & 0xF, 16));
            }
            return sb.toString();
        } catch (Exception e) {
            return "";
        }
    }
}
