idf_component_register(SRC_DIRS .
						INCLUDE_DIRS .
						REQUIRES json tools platform_config display wifi-manager esp_http_client esp-tls mbedtls esp_wifi nvs_flash esp_timer app_update
						PRIV_REQUIRES soc esp32
)
