/*
 * Xerovolt Aegis — on-device security telemetry service for squeezelite-esp32.
 *
 * This is the squeezelite-native port of the standalone Aegis smoke-test
 * (xerovolt-aegis/firmware/esp32-telemetry). Unlike the smoke test, this does
 * NOT bring up Wi-Fi/NVS or own app_main — squeezelite's wifi-manager already
 * owns the network. Instead we register for the existing network-up callback
 * (like raop_sink) and run a small periodic FreeRTOS task (like monitor) that
 * HMAC-signs a telemetry JSON body and HTTPS-POSTs it to the Aegis API.
 *
 * Wire format is kept byte-for-byte compatible with the working smoke test and
 * the backend (aegis-api/app/core/hmac.py v1 + schemas.py:TelemetryEvent):
 *   - HMAC-SHA256 over the EXACT request-body bytes, hex-encoded, carried in the
 *     X-Aegis-Signature header (no JSON canonicalization).
 *   - Authorization: Bearer <device api key>.
 *
 * Provisioning (no reflash needed): the five settings below are read from NVS
 * via the platform_config layer, so they can be set from the device's config
 * UI. Compile-time Kconfig values ("Aegis Security Telemetry" menu) seed the
 * defaults. The service stays dormant unless aegis_en is truthy AND a URL/key
 * are present.
 *
 * OUT OF SCOPE (later device-identity / OTA slices): Secure Boot, Flash
 * Encryption, mTLS/X.509 provisioning. Transport security here is server-auth
 * TLS via the esp_crt_bundle (CONFIG_MBEDTLS_CERTIFICATE_BUNDLE=y).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_log.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "esp_heap_caps.h"
#include "esp_wifi.h"
#include "esp_app_format.h"
#include "esp_ota_ops.h"
#include "esp_http_client.h"
#include "esp_crt_bundle.h"
#include "mbedtls/md.h"

#include "platform_config.h"
#include "network_services.h"
#include "tools.h"

static const char *TAG = "aegis";

/* is_network_connected() is defined (non-static) in main/esp_app_main.c. */
extern bool is_network_connected(void);

/* ── runtime config (NVS-backed, Kconfig-seeded) ─────────────────────────────── */
#ifndef CONFIG_AEGIS_API_URL
#define CONFIG_AEGIS_API_URL "https://aegis-api.example.run.app"
#endif
#ifndef CONFIG_AEGIS_DEVICE_API_KEY
#define CONFIG_AEGIS_DEVICE_API_KEY "dev_xxx"
#endif
#ifndef CONFIG_AEGIS_DEVICE_HMAC_KEY
#define CONFIG_AEGIS_DEVICE_HMAC_KEY "deadbeef"
#endif
#ifndef CONFIG_AEGIS_POST_INTERVAL_S
#define CONFIG_AEGIS_POST_INTERVAL_S 10
#endif

static char    *s_api_url;
static char    *s_api_key;
static char    *s_hmac_key;
static uint32_t  s_interval_s = CONFIG_AEGIS_POST_INTERVAL_S;
static bool      s_started;     /* task-start guard (callback may fire repeatedly) */

/* ── HMAC helpers (identical scheme to the smoke test / hmac.py v1) ───────────── */
static void to_hex(const unsigned char *in, size_t n, char *out) {
    static const char *h = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[i * 2]     = h[(in[i] >> 4) & 0xF];
        out[i * 2 + 1] = h[in[i] & 0xF];
    }
    out[n * 2] = '\0';
}

static void hmac_sha256_hex(const char *key, const char *msg, char *hex_out) {
    unsigned char mac[32];
    const mbedtls_md_info_t *info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    mbedtls_md_hmac(info, (const unsigned char *)key, strlen(key),
                    (const unsigned char *)msg, strlen(msg), mac);
    to_hex(mac, sizeof(mac), hex_out);
}

/* ISO-8601 UTC timestamp once SNTP has set the clock; epoch fallback otherwise
 * (the backend accepts either — TelemetryEvent.timestamp is just a datetime). */
static void iso_timestamp(char *out, size_t n) {
    time_t now = time(NULL);
    struct tm tm_utc;
    if (now > 1600000000 && gmtime_r(&now, &tm_utc)) {  /* clock looks real */
        strftime(out, n, "%Y-%m-%dT%H:%M:%SZ", &tm_utc);
    } else {
        snprintf(out, n, "1970-01-01T00:00:00Z");
    }
}

static void post_telemetry(void) {
    /* Real chip metrics where cheap to read; the rest are representative. */
    uint32_t heap = heap_caps_get_free_size(MALLOC_CAP_INTERNAL);
    long long uptime_s = esp_timer_get_time() / 1000000;

    int rssi = 0;  /* stays 0 on Ethernet / when not associated */
    wifi_ap_record_t ap;
    if (esp_wifi_sta_get_ap_info(&ap) == ESP_OK) rssi = ap.rssi;

    const char *fw = "0.0.0";
    const esp_app_desc_t *desc = esp_ota_get_app_description();
    if (desc && desc->version[0]) fw = desc->version;

    char ts[32];
    iso_timestamp(ts, sizeof(ts));

    char body[640];
    snprintf(body, sizeof(body),
        "{\"device_type\":\"speaker\",\"firmware_ver\":\"%s\",\"protocol\":\"https\","
        "\"timestamp\":\"%s\","
        "\"metrics\":{\"cpu_usage\":5,\"heap_free\":%lu,\"wifi_rssi\":%d,"
        "\"uptime_s\":%lld,\"temp_c\":42},"
        "\"network\":{\"bytes_in\":1024,\"bytes_out\":1024,"
        "\"conn_attempts\":1,\"failed_auths\":0}}",
        fw, ts, (unsigned long)heap, rssi, uptime_s);

    char sig[65];
    hmac_sha256_hex(s_hmac_key, body, sig);

    char auth[192];
    snprintf(auth, sizeof(auth), "Bearer %s", s_api_key);

    char url[256];
    snprintf(url, sizeof(url), "%s/v1/telemetry", s_api_url);

    esp_http_client_config_t cfg = {
        .url = url,
        .method = HTTP_METHOD_POST,
        .crt_bundle_attach = esp_crt_bundle_attach,  /* server-auth TLS via cert bundle */
        .timeout_ms = 10000,
    };
    esp_http_client_handle_t c = esp_http_client_init(&cfg);
    if (!c) {
        ESP_LOGE(TAG, "http client init failed");
        return;
    }
    esp_http_client_set_header(c, "Content-Type", "application/json");
    esp_http_client_set_header(c, "Authorization", auth);
    esp_http_client_set_header(c, "X-Aegis-Signature", sig);
    esp_http_client_set_post_field(c, body, strlen(body));

    esp_err_t err = esp_http_client_perform(c);
    if (err == ESP_OK) {
        ESP_LOGI(TAG, "telemetry POST -> HTTP %d", esp_http_client_get_status_code(c));
    } else {
        ESP_LOGE(TAG, "telemetry POST failed: %s", esp_err_to_name(err));
    }
    esp_http_client_cleanup(c);
}

static void aegis_task(void *arg) {
    ESP_LOGI(TAG, "telemetry task up — posting every %us to %s", s_interval_s, s_api_url);
    while (1) {
        if (is_network_connected()) {
            post_telemetry();
        }
        vTaskDelay(pdMS_TO_TICKS(s_interval_s * 1000));
    }
}

/* Network-up callback (Wi-Fi or Ethernet). May fire more than once across
 * reconnects, so start the worker task exactly once. */
static void aegis_net_up(nm_state_t state, int sub_state) {
    if (s_started) return;
    s_started = true;
    /* 8 KB stack: the TLS handshake against the cert bundle is stack-hungry
     * (matches the size the repo's http_downloader uses in tools.c). */
    xTaskCreate(aegis_task, "aegis_telemetry", 8 * 1024, NULL, ESP_TASK_PRIO_MIN + 1, NULL);
}

void aegis_telemetry_svc_init(void) {
    /* enabled? */
    char *en = config_alloc_get_default(NVS_TYPE_STR, "aegis_en", "0", 0);
    bool enabled = en && (*en == '1' || *en == 'Y' || *en == 'y');
    FREE_AND_NULL(en);
    if (!enabled) {
        ESP_LOGI(TAG, "Aegis telemetry disabled (set NVS 'aegis_en'=1 to enable)");
        return;
    }

    s_api_url  = config_alloc_get_default(NVS_TYPE_STR, "aegis_url",  CONFIG_AEGIS_API_URL, 0);
    s_api_key  = config_alloc_get_default(NVS_TYPE_STR, "aegis_key",  CONFIG_AEGIS_DEVICE_API_KEY, 0);
    s_hmac_key = config_alloc_get_default(NVS_TYPE_STR, "aegis_hmac", CONFIG_AEGIS_DEVICE_HMAC_KEY, 0);

    char *intv = config_alloc_get_default(NVS_TYPE_STR, "aegis_int", NULL, 0);
    if (intv && *intv) {
        int v = atoi(intv);
        if (v > 0) s_interval_s = (uint32_t)v;
    }
    FREE_AND_NULL(intv);

    if (!s_api_url || !*s_api_url || !s_api_key || !*s_api_key || !s_hmac_key || !*s_hmac_key) {
        ESP_LOGW(TAG, "Aegis telemetry enabled but URL/key/hmac not set — staying idle");
        return;
    }

    ESP_LOGI(TAG, "Aegis telemetry armed — waiting for network");
    network_register_state_callback(NETWORK_WIFI_ACTIVE_STATE, WIFI_CONNECTED_STATE,      "aegis_telemetry", aegis_net_up);
    network_register_state_callback(NETWORK_ETH_ACTIVE_STATE,  ETH_ACTIVE_CONNECTED_STATE, "aegis_telemetry", aegis_net_up);
}
