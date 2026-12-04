package com.claire.guard;

import android.content.Context;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * 官方版本清单。
 *
 * 内置 assets/versions.json 只保存“历史版本”，避免 APK 内写入自身 SHA
 * 造成哈希自指；当前版本从官网 versions.json 在线获取。
 */
public final class VersionManifest {

    public static final class Entry {
        public final String version;
        public final String sha256;
        public final String date;

        Entry(String version, String sha256, String date) {
            this.version = version;
            this.sha256 = sha256;
            this.date = date;
        }
    }

    public final String latest;
    public final List<Entry> entries;

    private VersionManifest(String latest, List<Entry> entries) {
        this.latest = latest;
        this.entries = entries;
    }

    public static VersionManifest load(Context c) {
        try (InputStream in = c.getAssets().open("versions.json")) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            int n;
            while ((n = in.read(buf)) != -1) out.write(buf, 0, n);
            return parse(new String(out.toByteArray(), "UTF-8"));
        } catch (Exception e) {
            return null;
        }
    }

    /** 解析失败返回 null（开发版或清单缺失时不做拦截）。 */
    public static VersionManifest parse(String json) {
        try {
            JSONObject root = new JSONObject(json);
            String latest = root.optString("latest", "");
            JSONArray arr = root.optJSONArray("versions");
            if (latest.isEmpty() || arr == null) return null;
            List<Entry> list = new ArrayList<>();
            for (int i = 0; i < arr.length(); i++) {
                JSONObject o = arr.optJSONObject(i);
                if (o == null) continue;
                String v = o.optString("version", "");
                String sha = o.optString("sha256", "");
                if (!v.isEmpty() && !sha.isEmpty()) {
                    list.add(new Entry(v, sha.toLowerCase(Locale.US), o.optString("date", "")));
                }
            }
            return list.isEmpty() ? null : new VersionManifest(latest, list);
        } catch (Exception e) {
            return null;
        }
    }

    public Entry findBySha(String sha) {
        if (sha == null) return null;
        String s = sha.toLowerCase(Locale.US);
        for (Entry e : entries) {
            if (e.sha256.equals(s)) return e;
        }
        return null;
    }

    public Entry latestEntry() {
        for (Entry e : entries) {
            if (e.version.equals(latest)) return e;
        }
        return entries.isEmpty() ? null : entries.get(entries.size() - 1);
    }
}
