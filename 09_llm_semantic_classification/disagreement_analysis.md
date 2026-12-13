# Task 7 — ML vs LLM Disagreement Analysis

## 1. Disagreement Summary
- Total test APKs: **278**
- ML vs Qwen 2.5 3B disagreements: **134** / 260
- ML vs Llama 3.1 8B disagreements: **112** / 276
- Qwen 2.5 3B vs Llama 3.1 8B disagreements: **118** / 258
- ML vs Mistral Small 24B (Recovered) disagreements: **136** / 277
- Total APKs with at least one pairwise disagreement: **241** (full per-APK records in `detailed_disagreement_analysis.jsonl`)

## 2. Representative Disagreement Case Studies (Evidence-Grounded)

### Case 1: `EV_TEST_0003` (`d16250308344bf9e`)
- **APK Identification:** `sha256=00a004d5dc4e02bd214a3ab6630a629c9d6e1ab3521ae7fc10ed553d339685c9` | Ground Truth: **BENIGN**
- **Predictions:** ML=`MALICIOUS` (0.4048) | Qwen=`BENIGN` (0.05) | Llama=`MALICIOUS` (0.8) | Mistral-24B=`BENIGN` (0.2)
- **Correctness:** ML=False, Qwen=True, Llama=False, Mistral-24B=True
- **Original Static Evidence:** perms=27 (dangerous=0: []), combos=['BOOT_PERSISTENCE + INTERNET'], nonzero_APIs={'telephony': 8, 'contacts': 2, 'location': 2, 'network': 46, 'file_io': 48, 'reflection': 51, 'dyn_load': 4, 'exec': 6, 'accessibility': 89, 'crypto': 26, 'webview': 88}, classes=9740, static_urls=49, short_names=0.5322
- **Reason for Disagreement:** Llama 3.1 8B flagged BENIGN APK as MALICIOUS (prob=0.8), likely triggered by static presence of 0 dangerous permissions, 1 permission combo(s), or standard SDK APIs (e.g., network=46, reflection=51, webview=88). Locked LightGBM (Config B, thr=0.325) predicted MALICIOUS (prob=0.4048) using global tree splits on structured counts (perms=27, classes=9740, short_names=0.53).
- **Final Interpretation:** Ground truth is BENIGN; correct model(s): Qwen, Mistral-24B. Hypothesis grounded in static counts only (APK not executed).

### Case 2: `EV_TEST_0004` (`c25608ab98d5d617`)
- **APK Identification:** `sha256=00a011fafff88ab0a4091a5ad7cf1a60ed117e1b3b6a246aa54abddb11b358c8` | Ground Truth: **BENIGN**
- **Predictions:** ML=`MALICIOUS` (0.6554) | Qwen=`BENIGN` (0.05) | Llama=`MALICIOUS` (0.8) | Mistral-24B=`BENIGN` (0.3)
- **Correctness:** ML=False, Qwen=True, Llama=False, Mistral-24B=True
- **Original Static Evidence:** perms=5 (dangerous=2: ['android.permission.READ_EXTERNAL_STORAGE', 'android.permission.WRITE_EXTERNAL_STORAGE']), combos=[], nonzero_APIs={'sms': 3, 'telephony': 4, 'contacts': 1, 'location': 8, 'camera_audio': 30, 'network': 76, 'file_io': 76, 'reflection': 30, 'dyn_load': 1, 'exec': 3, 'accessibility': 158, 'crypto': 45, 'webview': 49}, classes=4820, static_urls=127, short_names=0.0083
- **Reason for Disagreement:** Llama 3.1 8B flagged BENIGN APK as MALICIOUS (prob=0.8), likely triggered by static presence of 2 dangerous permissions, 0 permission combo(s), or standard SDK APIs (e.g., network=76, reflection=30, webview=49). Locked LightGBM (Config B, thr=0.325) predicted MALICIOUS (prob=0.6554) using global tree splits on structured counts (perms=5, classes=4820, short_names=0.01).
- **Final Interpretation:** Ground truth is BENIGN; correct model(s): Qwen, Mistral-24B. Hypothesis grounded in static counts only (APK not executed).

### Case 3: `EV_TEST_0005` (`b2929e9fc8881733`)
- **APK Identification:** `sha256=00a02b2a51bda1f15bb428aea1aa48bc8df4ab36d25d0403e8129e677cbf0be1` | Ground Truth: **BENIGN**
- **Predictions:** ML=`MALICIOUS` (0.5243) | Qwen=`BENIGN` (0.05) | Llama=`MALICIOUS` (0.8) | Mistral-24B=`MALICIOUS` (0.7)
- **Correctness:** ML=False, Qwen=True, Llama=False, Mistral-24B=False
- **Original Static Evidence:** perms=11 (dangerous=4: ['android.permission.ACCESS_COARSE_LOCATION', 'android.permission.ACCESS_FINE_LOCATION', 'android.permission.READ_EXTERNAL_STORAGE', 'android.permission.WRITE_EXTERNAL_STORAGE']), combos=['LOCATION + INTERNET', 'BOOT_PERSISTENCE + INTERNET'], nonzero_APIs={'telephony': 10, 'contacts': 2, 'location': 2, 'network': 47, 'file_io': 50, 'reflection': 29, 'dyn_load': 2, 'exec': 9, 'accessibility': 71, 'crypto': 27, 'webview': 48}, classes=11328, static_urls=76, short_names=0.4949
- **Reason for Disagreement:** Llama 3.1 8B flagged BENIGN APK as MALICIOUS (prob=0.8), likely triggered by static presence of 4 dangerous permissions, 2 permission combo(s), or standard SDK APIs (e.g., network=47, reflection=29, webview=48). Locked LightGBM (Config B, thr=0.325) predicted MALICIOUS (prob=0.5243) using global tree splits on structured counts (perms=11, classes=11328, short_names=0.49). Mistral Small 24B predicted MALICIOUS (prob=0.7).
- **Final Interpretation:** Ground truth is BENIGN; correct model(s): Qwen. Hypothesis grounded in static counts only (APK not executed).

### Case 4: `EV_TEST_0006` (`a34e1b67ea04f14b`)
- **APK Identification:** `sha256=00a0a8745a05cd6824e1cbc66f7dac25eeef397c1441005251fb6a1e73716e26` | Ground Truth: **BENIGN**
- **Predictions:** ML=`MALICIOUS` (0.6096) | Qwen=`BENIGN` (0.05) | Llama=`MALICIOUS` (0.8) | Mistral-24B=`BENIGN` (0.2)
- **Correctness:** ML=False, Qwen=True, Llama=False, Mistral-24B=True
- **Original Static Evidence:** perms=4 (dangerous=2: ['android.permission.READ_EXTERNAL_STORAGE', 'android.permission.WRITE_EXTERNAL_STORAGE']), combos=['PACKAGE_INSTALL_CAPABILITY + INTERNET'], nonzero_APIs={'network': 2, 'file_io': 11, 'reflection': 14, 'exec': 2, 'accessibility': 111}, classes=1029, static_urls=1, short_names=0.5238
- **Reason for Disagreement:** Llama 3.1 8B flagged BENIGN APK as MALICIOUS (prob=0.8), likely triggered by static presence of 2 dangerous permissions, 1 permission combo(s), or standard SDK APIs (e.g., network=2, reflection=14, webview=0). Locked LightGBM (Config B, thr=0.325) predicted MALICIOUS (prob=0.6096) using global tree splits on structured counts (perms=4, classes=1029, short_names=0.52).
- **Final Interpretation:** Ground truth is BENIGN; correct model(s): Qwen, Mistral-24B. Hypothesis grounded in static counts only (APK not executed).

### Case 5: `EV_TEST_0008` (`70be4c513313af3e`)
- **APK Identification:** `sha256=00a0e46c5add02e529821ad39211d79cf941be9e680484e3fc4e58b416dbaa22` | Ground Truth: **BENIGN**
- **Predictions:** ML=`MALICIOUS` (0.4270) | Qwen=`MALICIOUS` (0.8) | Llama=`MALICIOUS` (0.8) | Mistral-24B=`BENIGN` (0.3)
- **Correctness:** ML=False, Qwen=False, Llama=False, Mistral-24B=True
- **Original Static Evidence:** perms=18 (dangerous=7: ['android.permission.ACCESS_COARSE_LOCATION', 'android.permission.ACCESS_FINE_LOCATION', 'android.permission.BLUETOOTH_CONNECT', 'android.permission.BLUETOOTH_SCAN', 'android.permission.CAMERA']), combos=['LOCATION + INTERNET', 'CAMERA_OR_AUDIO + INTERNET', 'BOOT_PERSISTENCE + INTERNET'], nonzero_APIs={'telephony': 5, 'contacts': 3, 'location': 7, 'camera_audio': 20, 'network': 80, 'file_io': 50, 'reflection': 32, 'dyn_load': 3, 'exec': 10, 'accessibility': 92, 'crypto': 21, 'webview': 1}, classes=10226, static_urls=14, short_names=0.5806
- **Reason for Disagreement:** Llama 3.1 8B flagged BENIGN APK as MALICIOUS (prob=0.8), likely triggered by static presence of 7 dangerous permissions, 3 permission combo(s), or standard SDK APIs (e.g., network=80, reflection=32, webview=1). Qwen 2.5 3B predicted MALICIOUS (prob=0.8) on a BENIGN APK with 7 dangerous permissions and 14 static URLs. Locked LightGBM (Config B, thr=0.325) predicted MALICIOUS (prob=0.4270) using global tree splits on structured counts (perms=18, classes=10226, short_names=0.58).
- **Final Interpretation:** Ground truth is BENIGN; correct model(s): Mistral-24B. Hypothesis grounded in static counts only (APK not executed).

### Case 6: `EV_TEST_0002` (`cc4165e8df83d381`)
- **APK Identification:** `sha256=000a6f300aad21d84244d4bda5362d6bdbf7bb36fc31b74f70a5693586a7b417` | Ground Truth: **BENIGN**
- **Predictions:** ML=`BENIGN` (0.1956) | Qwen=`MALICIOUS` (0.85) | Llama=`MALICIOUS` (0.8) | Mistral-24B=`BENIGN` (0.3)
- **Correctness:** ML=True, Qwen=False, Llama=False, Mistral-24B=True
- **Original Static Evidence:** perms=12 (dangerous=5: ['android.permission.ACCESS_COARSE_LOCATION', 'android.permission.ACCESS_FINE_LOCATION', 'android.permission.CAMERA', 'android.permission.READ_EXTERNAL_STORAGE', 'android.permission.WRITE_EXTERNAL_STORAGE']), combos=['LOCATION + INTERNET', 'CAMERA_OR_AUDIO + INTERNET'], nonzero_APIs={'telephony': 9, 'contacts': 2, 'location': 22, 'camera_audio': 13, 'network': 154, 'file_io': 154, 'reflection': 114, 'dyn_load': 2, 'exec': 12, 'accessibility': 180, 'crypto': 89, 'webview': 53}, classes=32074, static_urls=105, short_names=0.014
- **Reason for Disagreement:** Llama 3.1 8B flagged BENIGN APK as MALICIOUS (prob=0.8), likely triggered by static presence of 5 dangerous permissions, 2 permission combo(s), or standard SDK APIs (e.g., network=154, reflection=114, webview=53). Qwen 2.5 3B predicted MALICIOUS (prob=0.85) on a BENIGN APK with 5 dangerous permissions and 105 static URLs.
- **Final Interpretation:** Ground truth is BENIGN; correct model(s): ML, Mistral-24B. Hypothesis grounded in static counts only (APK not executed).

### Case 7: `EV_TEST_0009` (`b72a21f4ec650b8f`)
- **APK Identification:** `sha256=00a1c4e0aabf16cd22761e8c8a03ab0820eaa5019ba987fcb873e74515063039` | Ground Truth: **BENIGN**
- **Predictions:** ML=`BENIGN` (0.2235) | Qwen=`BENIGN` (0.05) | Llama=`MALICIOUS` (0.8) | Mistral-24B=`MALICIOUS` (0.8)
- **Correctness:** ML=True, Qwen=True, Llama=False, Mistral-24B=False
- **Original Static Evidence:** perms=21 (dangerous=10: ['android.permission.ACCESS_COARSE_LOCATION', 'android.permission.ACCESS_FINE_LOCATION', 'android.permission.BLUETOOTH_CONNECT', 'android.permission.BLUETOOTH_SCAN', 'android.permission.CALL_PHONE']), combos=['SMS_CAPABILITY + INTERNET', 'TELEPHONY_OR_CALL_CAPABILITY + INTERNET', 'CONTACTS_OR_ACCOUNTS + INTERNET', 'LOCATION + INTERNET', 'CAMERA_OR_AUDIO + INTERNET', 'BOOT_PERSISTENCE + INTERNET'], nonzero_APIs={'sms': 2, 'telephony': 3, 'location': 5, 'camera_audio': 13, 'network': 33, 'file_io': 35, 'reflection': 34, 'dyn_load': 3, 'exec': 3, 'accessibility': 136, 'crypto': 5, 'webview': 208}, classes=7488, static_urls=29, short_names=0.486
- **Reason for Disagreement:** Llama 3.1 8B flagged BENIGN APK as MALICIOUS (prob=0.8), likely triggered by static presence of 10 dangerous permissions, 6 permission combo(s), or standard SDK APIs (e.g., network=33, reflection=34, webview=208). Mistral Small 24B predicted MALICIOUS (prob=0.8).
- **Final Interpretation:** Ground truth is BENIGN; correct model(s): ML, Qwen. Hypothesis grounded in static counts only (APK not executed).

### Case 8: `EV_TEST_0012` (`d16c54480f0ad212`)
- **APK Identification:** `sha256=00a5a23c7a3973adad1edca94f2f7c5305bad536254a43d5e5fc906446dff557` | Ground Truth: **BENIGN**
- **Predictions:** ML=`BENIGN` (0.2660) | Qwen=`FAILED` (nan) | Llama=`MALICIOUS` (0.8) | Mistral-24B=`BENIGN` (0.3)
- **Correctness:** ML=True, Qwen=None, Llama=False, Mistral-24B=True
- **Original Static Evidence:** perms=15 (dangerous=3: ['android.permission.READ_EXTERNAL_STORAGE', 'android.permission.READ_PHONE_STATE', 'android.permission.WRITE_EXTERNAL_STORAGE']), combos=['TELEPHONY_OR_CALL_CAPABILITY + INTERNET', 'BOOT_PERSISTENCE + INTERNET'], nonzero_APIs={'telephony': 33, 'contacts': 2, 'location': 27, 'camera_audio': 11, 'network': 142, 'file_io': 133, 'reflection': 78, 'dyn_load': 6, 'exec': 11, 'accessibility': 172, 'crypto': 43, 'webview': 194}, classes=21850, static_urls=152, short_names=0.0732
- **Reason for Disagreement:** Llama 3.1 8B flagged BENIGN APK as MALICIOUS (prob=0.8), likely triggered by static presence of 3 dangerous permissions, 2 permission combo(s), or standard SDK APIs (e.g., network=142, reflection=78, webview=194).
- **Final Interpretation:** Ground truth is BENIGN; correct model(s): ML, Mistral-24B. Hypothesis grounded in static counts only (APK not executed).

### Case 9: `EV_TEST_0017` (`0534ed1f02c65eec`)
- **APK Identification:** `sha256=00a7ea515af1b1ede74b8be789f796d80aeed36b4e044c67e98de986647b8a9f` | Ground Truth: **BENIGN**
- **Predictions:** ML=`BENIGN` (0.2751) | Qwen=`MALICIOUS` (0.8) | Llama=`MALICIOUS` (0.8) | Mistral-24B=`BENIGN` (0.3)
- **Correctness:** ML=True, Qwen=False, Llama=False, Mistral-24B=True
- **Original Static Evidence:** perms=14 (dangerous=1: ['android.permission.POST_NOTIFICATIONS']), combos=['BOOT_PERSISTENCE + INTERNET'], nonzero_APIs={'telephony': 7, 'location': 3, 'network': 57, 'file_io': 47, 'reflection': 31, 'dyn_load': 3, 'exec': 5, 'accessibility': 129, 'crypto': 30, 'webview': 41}, classes=10815, static_urls=87, short_names=0.6097
- **Reason for Disagreement:** Llama 3.1 8B flagged BENIGN APK as MALICIOUS (prob=0.8), likely triggered by static presence of 1 dangerous permissions, 1 permission combo(s), or standard SDK APIs (e.g., network=57, reflection=31, webview=41). Qwen 2.5 3B predicted MALICIOUS (prob=0.8) on a BENIGN APK with 1 dangerous permissions and 87 static URLs.
- **Final Interpretation:** Ground truth is BENIGN; correct model(s): ML, Mistral-24B. Hypothesis grounded in static counts only (APK not executed).

### Case 10: `EV_TEST_0018` (`0a77234d934ab544`)
- **APK Identification:** `sha256=00a7f63e62b744497d39ea3f7b2c26739c7ff9a7d84be245df8dabb5fa5f6e9e` | Ground Truth: **BENIGN**
- **Predictions:** ML=`BENIGN` (0.1395) | Qwen=`MALICIOUS` (0.8) | Llama=`MALICIOUS` (0.8) | Mistral-24B=`BENIGN` (0.3)
- **Correctness:** ML=True, Qwen=False, Llama=False, Mistral-24B=True
- **Original Static Evidence:** perms=12 (dangerous=2: ['android.permission.CAMERA', 'android.permission.WRITE_EXTERNAL_STORAGE']), combos=['CAMERA_OR_AUDIO + INTERNET', 'BOOT_PERSISTENCE + INTERNET'], nonzero_APIs={'telephony': 5, 'location': 1, 'camera_audio': 11, 'network': 38, 'file_io': 41, 'reflection': 26, 'dyn_load': 3, 'exec': 3, 'accessibility': 114, 'crypto': 7, 'webview': 48}, classes=7671, static_urls=26, short_names=0.6929
- **Reason for Disagreement:** Llama 3.1 8B flagged BENIGN APK as MALICIOUS (prob=0.8), likely triggered by static presence of 2 dangerous permissions, 2 permission combo(s), or standard SDK APIs (e.g., network=38, reflection=26, webview=48). Qwen 2.5 3B predicted MALICIOUS (prob=0.8) on a BENIGN APK with 2 dangerous permissions and 26 static URLs.
- **Final Interpretation:** Ground truth is BENIGN; correct model(s): ML, Mistral-24B. Hypothesis grounded in static counts only (APK not executed).
