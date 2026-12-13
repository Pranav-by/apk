"""Project-wide configuration, paths, and static feature definitions."""

from pathlib import Path

PROJECT_ROOT = Path("/media/pranav/HP P900/apks")
BENIGN_DIR = PROJECT_ROOT / "b"
MALWARE_DIR = PROJECT_ROOT / "m"
DATASETS_DIR = PROJECT_ROOT / "datasets"
OUTPUTS_DIR = PROJECT_ROOT / "outputs"
LOGS_DIR = PROJECT_ROOT / "logs"
DOCS_DIR = PROJECT_ROOT / "documentation"

HASH_CHUNK_SIZE = 8 * 1024 * 1024  # 8 MB streaming chunks

# Media & Archive Extension Rules (disjoint sets to avoid double counting)
ICON_DIR_PREFIXES = ("res/mipmap",)
IMAGE_EXTENSIONS = (".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp")
VIDEO_EXTENSIONS = (".mp4", ".3gp", ".mkv", ".webm", ".avi", ".mov")
AUDIO_EXTENSIONS = (".mp3", ".wav", ".ogg", ".aac", ".m4a", ".flac")

# AOSP Dangerous Permissions (API 23-35 core set)
DANGEROUS_PERMISSIONS = frozenset({
    "android.permission.READ_CALENDAR",
    "android.permission.WRITE_CALENDAR",
    "android.permission.CAMERA",
    "android.permission.READ_CONTACTS",
    "android.permission.WRITE_CONTACTS",
    "android.permission.GET_ACCOUNTS",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_COARSE_LOCATION",
    "android.permission.ACCESS_BACKGROUND_LOCATION",
    "android.permission.RECORD_AUDIO",
    "android.permission.READ_PHONE_STATE",
    "android.permission.READ_PHONE_NUMBERS",
    "android.permission.CALL_PHONE",
    "android.permission.ANSWER_PHONE_CALLS",
    "android.permission.READ_CALL_LOG",
    "android.permission.WRITE_CALL_LOG",
    "android.permission.ADD_VOICEMAIL",
    "android.permission.USE_SIP",
    "android.permission.PROCESS_OUTGOING_CALLS",
    "android.permission.BODY_SENSORS",
    "android.permission.ACTIVITY_RECOGNITION",
    "android.permission.SEND_SMS",
    "android.permission.RECEIVE_SMS",
    "android.permission.READ_SMS",
    "android.permission.RECEIVE_WAP_PUSH",
    "android.permission.RECEIVE_MMS",
    "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.WRITE_EXTERNAL_STORAGE",
    "android.permission.READ_MEDIA_IMAGES",
    "android.permission.READ_MEDIA_VIDEO",
    "android.permission.READ_MEDIA_AUDIO",
    "android.permission.POST_NOTIFICATIONS",
    "android.permission.BLUETOOTH_SCAN",
    "android.permission.BLUETOOTH_CONNECT",
    "android.permission.BLUETOOTH_ADVERTISE",
    "android.permission.NEARBY_WIFI_DEVICES",
})

# Static API Reference Matching Rules (matched against DEX class descriptors / method names)
API_REF_GROUPS = {
    "sms": ("Landroid/telephony/SmsManager;", "Landroid/telephony/gsm/SmsManager;"),
    "telephony": ("Landroid/telephony/TelephonyManager;", "Landroid/telephony/SubscriptionManager;"),
    "contacts": ("Landroid/provider/ContactsContract",),
    "location": (
        "Landroid/location/LocationManager;",
        "Lcom/google/android/gms/location/FusedLocationProviderClient;",
        "Lcom/google/android/gms/location/LocationServices;",
    ),
    "camera_audio": (
        "Landroid/hardware/Camera;",
        "Landroid/hardware/camera2/CameraManager;",
        "Landroid/media/MediaRecorder;",
        "Landroid/media/AudioRecord;",
    ),
    "network": (
        "Ljava/net/HttpURLConnection;",
        "Ljavax/net/ssl/HttpsURLConnection;",
        "Ljava/net/Socket;",
        "Ljava/net/ServerSocket;",
        "Ljava/net/URL;",
        "Lokhttp3/OkHttpClient;",
    ),
    "file_io": (
        "Ljava/io/File;",
        "Ljava/io/FileOutputStream;",
        "Ljava/io/FileInputStream;",
    ),
    "reflection": (
        "Ljava/lang/reflect/Method;",
        "Ljava/lang/reflect/Field;",
        "Ljava/lang/reflect/Constructor;",
    ),
    "dyn_load": (
        "Ldalvik/system/DexClassLoader;",
        "Ldalvik/system/PathClassLoader;",
        "Ldalvik/system/InMemoryDexClassLoader;",
        "Ldalvik/system/BaseDexClassLoader;",
    ),
    "exec": (
        "Ljava/lang/Runtime;",
        "Ljava/lang/ProcessBuilder;",
    ),
    "accessibility": (
        "Landroid/accessibilityservice/AccessibilityService;",
        "Landroid/view/accessibility/AccessibilityNodeInfo;",
        "Landroid/view/accessibility/AccessibilityEvent;",
    ),
    "crypto": (
        "Ljavax/crypto/Cipher;",
        "Ljavax/crypto/spec/SecretKeySpec;",
        "Ljava/security/MessageDigest;",
        "Ljava/security/KeyPairGenerator;",
    ),
    "webview": (
        "Landroid/webkit/WebView;",
        "Landroid/webkit/WebSettings;",
        "Landroid/webkit/WebViewClient;",
    ),
}

# Multiprocessing defaults
DEFAULT_WORKERS = 4
DEFAULT_TIMEOUT_SEC = 90
LARGE_APK_THRESHOLD_BYTES = 150 * 1024 * 1024  # 150 MB

# ML-excluded columns (identifiers & audit-only variables)
ML_EXCLUDED_COLUMNS = frozenset({
    "sample_id",
    "duplicate_group",
    "apk_filename",
    "relative_apk_path",
    "sha256",
    "package_name",
    "version_name",
    "version_code",
    "raw_cert_sha256",
    "android_version",
    "min_sdk_version",
    "target_sdk_version",
    "extraction_status",
    "manifest_parse_ok",
    "dex_parse_ok",
    "cert_parse_ok",
    "media_parse_ok",
    "native_parse_ok",
    "cert_status",
})

