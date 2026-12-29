#ifndef CKMS_CONFIG_H
#define CKMS_CONFIG_H

#ifndef CONFIG
#define CONFIG "config.h"
#endif
#include CONFIG

#include "types.h"

/* CKMS internal/reported version follows the release tag (VERSION from config.h),
 * overridden at build time via -DCKMS_VERSION when built from build-release.sh. */
#ifndef CKMS_VERSION
#define CKMS_VERSION VERSION
#endif

#define CKMS_DEFAULT_MAX_REQUESTS 20
#define CKMS_DEFAULT_BAN_MINUTES  60
#define CKMS_DEFAULT_HEARTBEAT_INTERVAL 60
#define CKMS_DEFAULT_ONLINE_TIMEOUT      360
#define MAX_GEO_CACHE 2048
#define MAX_ANOMALY_ENTRIES 1024

typedef struct {
	uint32_t ip;
	char     country_code[8];
	time_t   cached_at;
} GeoCacheEntry;

typedef struct {
	uint32_t ip;
	int      conn_count;
	time_t   first_seen;
	time_t   last_seen;
} AnomalyEntry;

typedef struct {
	int_fast8_t  enabled;
	int          max_requests;
	int          window_minutes;
	int_fast8_t  remote_enabled;
	char         remote_url[512];
	char         remote_api_key[128];
	int_fast8_t  remote_ip_enabled;
	int_fast8_t  log_enabled;
	char         log_dir[512];
	int          log_retention_days;
	int_fast8_t  geo_filter_enabled;
	char         geo_allow_countries[256];
	char         geoip_database[512];
} CkmsConfig;

extern CkmsConfig g_ckms_config;

void ckms_config_init();
int ckms_config_load(const char* ini_file);
int ckms_config_file_loaded();
int_fast8_t ckms_config_get_remote_enabled();
const char* ckms_config_get_remote_url();
const char* ckms_config_get_remote_api_key();

#endif
