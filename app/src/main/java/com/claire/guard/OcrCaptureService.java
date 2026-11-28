package com.claire.guard;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.graphics.Bitmap;
import android.graphics.PixelFormat;
import android.hardware.display.DisplayManager;
import android.hardware.display.VirtualDisplay;
import android.media.Image;
import android.media.ImageReader;
import android.media.projection.MediaProjection;
import android.media.projection.MediaProjectionManager;
import android.os.Build;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.IBinder;
import android.util.DisplayMetrics;
import android.view.WindowManager;

import com.google.mlkit.vision.common.InputImage;
import com.google.mlkit.vision.text.Text;
import com.google.mlkit.vision.text.TextRecognition;
import com.google.mlkit.vision.text.TextRecognizer;
import com.google.mlkit.vision.text.chinese.ChineseTextRecognizerOptions;

import androidx.annotation.Nullable;

/**
 * 真 OCR 采集服务（前台 mediaProjection 类型）：
 * VirtualDisplay + ImageReader 抓屏 → 降采样 → ML Kit 中文离线识别 →
 * LockwareDetector 置信度判定 → 冻结。
 * 锁机病毒防护的话术检测已全量收敛到本真 OCR 路径（不再走无障碍读屏文字），
 * 可覆盖锁机界面用手绘位图文字、无障碍读不到的场景。
 *
 * 误报闸门：前台应用（无障碍 AutoGrantService 跟踪）非"高危盯梢分层"时，
 * 识别结果不处置——看锁机病毒讲解视频不会误触发。录屏授权每次开机需重新授予
 * （系统限制），主界面/设置页在服务未运行而开关打开时会重新引导授权。
 */
public class OcrCaptureService extends Service {

    public static final String EXTRA_RESULT_CODE = "result_code";
    public static final String EXTRA_DATA = "data";

    private static final String CHANNEL_ID = "ocr_channel";
    private static final int NOTIFICATION_ID = 1003;
    /** 抓屏/识别间隔：约 0.5 帧/秒，兼顾功耗与实时性。 */
    private static final long FRAME_INTERVAL_MS = 2000;
    /** 送入识别前把帧降采样到该最大边长，控制 CPU/内存占用。 */
    private static final int MAX_FRAME_EDGE = 1080;

    private static volatile boolean running = false;

    private static final java.util.concurrent.ExecutorService EXECUTOR =
            java.util.concurrent.Executors.newSingleThreadExecutor();

    public static boolean isRunning() {
        return running;
    }

    private MediaProjection projection;
    private VirtualDisplay display;
    private ImageReader reader;
    private HandlerThread captureThread;
    private Handler captureHandler;
    private TextRecognizer recognizer;
    private long lastFrameAt = 0;

    @Override
    public void onCreate() {
        super.onCreate();
        startForeground(NOTIFICATION_ID, buildNotification("正在等待录屏授权…"));
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent == null || intent.hasExtra("stop")) {
            stopSelf();
            return START_NOT_STICKY;
        }
        int resultCode = intent.getIntExtra(EXTRA_RESULT_CODE, -1);
        Intent data = intent.getParcelableExtra(EXTRA_DATA);
        if (resultCode < 0 || data == null) {
            stopSelf();
            return START_NOT_STICKY;
        }
        startCapture(resultCode, data);
        return START_NOT_STICKY;
    }

    private void startCapture(int resultCode, Intent data) {
        MediaProjectionManager mpm =
                (MediaProjectionManager) getSystemService(Context.MEDIA_PROJECTION_SERVICE);
        if (mpm == null) {
            stopSelf();
            return;
        }
        try {
            projection = mpm.getMediaProjection(resultCode, data);
        } catch (Exception e) {
            stopSelf();
            return;
        }
        if (projection == null) {
            stopSelf();
            return;
        }
        running = true;
        updateNotification("OCR 锁机防护运行中（真 OCR 采集）");

        WindowManager wm = (WindowManager) getSystemService(Context.WINDOW_SERVICE);
        if (wm == null) {
            stopSelf();
            return;
        }
        DisplayMetrics dm = new DisplayMetrics();
        wm.getDefaultDisplay().getRealMetrics(dm);

        captureThread = new HandlerThread("jifeng-ocr-capture");
        captureThread.start();
        captureHandler = new Handler(captureThread.getLooper());

        // Android 14+ 强制要求：必须先注册 MediaProjection.Callback，再调用
        // createVirtualDisplay，否则直接抛 IllegalStateException。此前顺序反了，
        // 14 及以上的机型一启动就崩，表现就是"OCR 无用 / 有话术被当成无话术"。
        projection.registerCallback(new MediaProjection.Callback() {
            @Override
            public void onStop() {
                stopSelf();
            }
        }, captureHandler);

        reader = ImageReader.newInstance(dm.widthPixels, dm.heightPixels,
                PixelFormat.RGBA_8888, 2);
        reader.setOnImageAvailableListener(new ImageReader.OnImageAvailableListener() {
            @Override
            public void onImageAvailable(ImageReader r) {
                long now = System.currentTimeMillis();
                Image image = null;
                try {
                    image = r.acquireLatestImage();
                } catch (Exception ignored) {
                }
                if (image == null) return;
                try {
                    if (now - lastFrameAt >= FRAME_INTERVAL_MS) {
                        lastFrameAt = now;
                        Bitmap frame = toBitmap(image);
                        if (frame != null) {
                            recognize(frame);
                        }
                    }
                } finally {
                    image.close();
                }
            }
        }, captureHandler);

        try {
            display = projection.createVirtualDisplay("jifeng-ocr",
                    dm.widthPixels, dm.heightPixels, dm.densityDpi,
                    DisplayManager.VIRTUAL_DISPLAY_FLAG_AUTO_MIRROR,
                    reader.getSurface(), null, captureHandler);
        } catch (Throwable t) {
            Prefs.addLog(this, "真 OCR 采集启动失败（无法创建虚拟屏幕）：" + t.getMessage());
            stopSelf();
            return;
        }

        recognizer = TextRecognition.getClient(new ChineseTextRecognizerOptions.Builder().build());
        Prefs.addLog(this, "真 OCR 采集已启动（录屏帧 + ML Kit 中文离线识别）");
    }

    /** Image(RGBA) → Bitmap，含 rowStride 对齐处理与降采样。 */
    private Bitmap toBitmap(Image image) {
        try {
            Image.Plane plane = image.getPlanes()[0];
            int width = image.getWidth();
            int height = image.getHeight();
            int rowStride = plane.getRowStride();
            int pixelStride = plane.getPixelStride();
            int alignedWidth = rowStride / pixelStride;

            Bitmap raw = Bitmap.createBitmap(alignedWidth, height, Bitmap.Config.ARGB_8888);
            raw.copyPixelsFromBuffer(plane.getBuffer());
            Bitmap cropped = alignedWidth == width
                    ? raw
                    : Bitmap.createBitmap(raw, 0, 0, width, height);
            if (cropped != raw) raw.recycle();

            int maxEdge = Math.max(cropped.getWidth(), cropped.getHeight());
            if (maxEdge > MAX_FRAME_EDGE) {
                float scale = (float) MAX_FRAME_EDGE / maxEdge;
                Bitmap scaled = Bitmap.createScaledBitmap(cropped,
                        Math.round(cropped.getWidth() * scale),
                        Math.round(cropped.getHeight() * scale), true);
                cropped.recycle();
                return scaled;
            }
            return cropped;
        } catch (Exception e) {
            return null;
        }
    }

    private void recognize(final Bitmap bitmap) {
        if (bitmap == null) return;
        if (recognizer == null) {
            bitmap.recycle();
            return;
        }
        try {
            InputImage image = InputImage.fromBitmap(bitmap, 0);
            // gms Task 只有 Executor/Activity 版回调重载，Handler 版不存在；
            // 用 captureHandler 包装成 Executor，识别结果仍回到采集线程
            java.util.concurrent.Executor mainExecutor = new java.util.concurrent.Executor() {
                @Override
                public void execute(Runnable command) {
                    captureHandler.post(command);
                }
            };
            recognizer.process(image)
                    .addOnSuccessListener(mainExecutor, new com.google.android.gms.tasks.OnSuccessListener<Text>() {
                        @Override
                        public void onSuccess(Text result) {
                            bitmap.recycle();
                            if (result == null) return;
                            String text = result.getText();
                            int confidence = LockwareDetector.confidence(text);
                            if (confidence < LockwareDetector.threshold(OcrCaptureService.this)) {
                                // 识别到字但不够阈值：写一条节流日志，便于现场判断是"没识别到"
                                // 还是"识别到了但话术特征不足"（此前完全无痕，看起来像 OCR 无用）
                                logWeakText(text, confidence);
                                return;
                            }

                            // 误报闸门：前台应用在可疑名单（评分>0）→ 处置；正常应用
                            // （如正在看讲解视频/刷视频）或未知前台 → 仅两条强特征相互
                            // 印证（≥200%）才处置。可疑名单为空的冷启动期间放行
                            if (!AutoGrantService.shouldHandleOcr(confidence)) {
                                logGatedHit(confidence);
                                return;
                            }

                            final Context app = getApplicationContext();
                            final int conf = confidence;
                            EXECUTOR.execute(new Runnable() {
                                @Override
                                public void run() {
                                    LockwareResponder.handle(app,
                                            AutoGrantService.currentFgPkg(), conf);
                                }
                            });
                        }
                    })
                    .addOnFailureListener(mainExecutor, new com.google.android.gms.tasks.OnFailureListener() {
                        @Override
                        public void onFailure(@androidx.annotation.NonNull Exception e) {
                            bitmap.recycle();
                        }
                    });
        } catch (Exception e) {
            bitmap.recycle();
        }
    }

    /** 弱识别日志节流（30 秒）：只在有文字时记录，避免刷屏。 */
    private static volatile long lastWeakLogAt;

    private void logWeakText(String text, int confidence) {
        if (text == null || text.trim().isEmpty()) return;
        long now = android.os.SystemClock.elapsedRealtime();
        if (now - lastWeakLogAt < 30_000) return;
        lastWeakLogAt = now;
        String sample = text.replace('\n', ' ').trim();
        if (sample.length() > 60) sample = sample.substring(0, 60) + "…";
        Prefs.addLog(this, "真 OCR 识别到文字但未达判定阈值（" + confidence + "%）：" + sample);
    }

    /** 命中阈值但被前台误报闸门挡下：同样留痕，避免"OCR 明明识别到了却没动作"。 */
    private static volatile long lastGatedLogAt;

    private void logGatedHit(int confidence) {
        long now = android.os.SystemClock.elapsedRealtime();
        if (now - lastGatedLogAt < 30_000) return;
        lastGatedLogAt = now;
        Prefs.addLog(this, "真 OCR 命中话术（" + confidence + "%）但前台应用不在可疑名单，"
                + "已按误报闸门放行（请确认前台是否确为锁机页面）");
    }

    @Override
    public void onDestroy() {
        running = false;
        try {
            if (recognizer != null) recognizer.close();
        } catch (Exception ignored) {
        }
        try {
            if (display != null) display.release();
        } catch (Exception ignored) {
        }
        try {
            if (reader != null) reader.close();
        } catch (Exception ignored) {
        }
        try {
            if (projection != null) projection.stop();
        } catch (Exception ignored) {
        }
        if (captureThread != null) captureThread.quitSafely();
        super.onDestroy();
    }

    @Nullable
    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }

    // ---------- 通知 ----------

    private void createChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationChannel channel = new NotificationChannel(CHANNEL_ID,
                    "OCR 锁机防护", NotificationManager.IMPORTANCE_LOW);
            getSystemService(NotificationManager.class).createNotificationChannel(channel);
        }
    }

    private Notification buildNotification(String text) {
        createChannel();
        Intent stop = new Intent(this, OcrCaptureService.class).putExtra("stop", true);
        PendingIntent stopPi = PendingIntent.getService(this, 0, stop,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        Notification.Builder builder = Build.VERSION.SDK_INT >= Build.VERSION_CODES.O
                ? new Notification.Builder(this, CHANNEL_ID)
                : new Notification.Builder(this);
        return builder
                .setContentTitle("疾风反病毒 · OCR 锁机防护")
                .setContentText(text)
                .setSmallIcon(android.R.drawable.ic_dialog_info)
                .setOngoing(true)
                .addAction(new Notification.Action.Builder(null, "停止", stopPi).build())
                .build();
    }

    private void updateNotification(String text) {
        getSystemService(NotificationManager.class).notify(NOTIFICATION_ID, buildNotification(text));
    }
}
