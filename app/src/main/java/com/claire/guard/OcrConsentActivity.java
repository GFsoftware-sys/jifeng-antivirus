package com.claire.guard;

import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.media.projection.MediaProjectionManager;
import android.os.Bundle;
import android.widget.Toast;

/**
 * 录屏授权中转：拉起系统的 MediaProjection 授权对话框，
 * 用户同意后把授权结果转发给 OcrCaptureService（Android 14+ 要求
 * 先启动 mediaProjection 类型的前台服务再取投影），随即自毁。
 */
public class OcrConsentActivity extends Activity {

    private static final int REQUESTProjection = 1001;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        MediaProjectionManager mpm =
                (MediaProjectionManager) getSystemService(Context.MEDIA_PROJECTION_SERVICE);
        if (mpm == null) {
            finish();
            return;
        }
        try {
            startActivityForResult(mpm.createScreenCaptureIntent(), REQUESTProjection);
        } catch (Exception e) {
            Toast.makeText(this, "无法发起录屏授权", Toast.LENGTH_SHORT).show();
            finish();
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode != REQUESTProjection) return;
        if (resultCode != RESULT_OK || data == null) {
            // 话术检测已全量走真 OCR：拒绝录屏授权 → 话术路径不可用，
            // 全屏覆盖窗检测保持开启；记录跳过标记，避免每次进主页反复弹窗
            Toast.makeText(this, "未授予录屏权限，锁机病毒防护仅保留全屏覆盖窗检测", Toast.LENGTH_LONG).show();
            Prefs.setOcrCaptureSkip(this, true);
        } else {
            Prefs.setOcrCaptureSkip(this, false);
            Intent svc = new Intent(this, OcrCaptureService.class)
                    .putExtra(OcrCaptureService.EXTRA_RESULT_CODE, resultCode)
                    .putExtra(OcrCaptureService.EXTRA_DATA, data);
            startForegroundService(svc);
        }
        finish();
    }
}
