#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif

#ifndef CONFIG
#define CONFIG "config.h"
#endif
#include CONFIG

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

#include "ckms_config.h"
#include "helpers.h"

CkmsConfig g_ckms_config;
static int g_ckms_config_file_loaded = 0;

static char* trim_line(char* s)
{
	while (isspace((unsigned char)*s)) s++;
	if (*s == 0) return s;
	char* end = s + strlen(s) - 1;
	while (end > s && isspace((unsigned char)*end)) end--;
	*(end + 1) = 0;
	return s;
}

static int str_to_int(const char* s, int default_val)
{
	if (!s || !*s) return default_val;
	char* endptr;
	int val = (int)strtol(s, &endptr, 10);
	if (*endptr && !isspace((unsigned char)*endptr)) return default_val;
	return val;
}

static int str_to_bool(const char* s, int default_val)
{
	if (!s || !*s) return default_val;
	if (!strcasecmp(s, "true") || !strcasecmp(s, "yes") || !strcasecmp(s, "1") || !strcasecmp(s, "on"))
		return 1;
	if (!strcasecmp(s, "false") || !strcasecmp(s, "no") || !strcasecmp(s, "0") || !strcasecmp(s, "off"))
		return 0;
	return default_val;
}

void ckms_config_init()
{
	memset(&g_ckms_config, 0, sizeof(g_ckms_config));
	g_ckms_config.enabled = 1;
	g_ckms_config.max_requests = CKMS_DEFAULT_MAX_REQUESTS;
	g_ckms_config.window_minutes = CKMS_DEFAULT_BAN_MINUTES;
	g_ckms_config.remote_enabled = 0;
	g_ckms_config.remote_ip_enabled = 0;
	g_ckms_config.geo_filter_enabled = 0;
	g_ckms_config.geo_allow_countries[0] = 0;
	g_ckms_config.geoip_database[0] = 0;
	g_ckms_config.log_enabled = 1;
	g_ckms_config.log_retention_days = 30;
	vlmcsd_snprintf(g_ckms_config.log_dir, sizeof(g_ckms_config.log_dir), "Log");
}

int ckms_config_load(const char* ini_file)
{
	FILE* f;
	char line[512];

	ckms_config_init();
	g_ckms_config_file_loaded = 0;

	if (!ini_file) ini_file = "config.ini";

	f = fopen(ini_file, "r");
	if (!f && strcmp(ini_file, "config.ini") != 0) f = fopen("config.ini", "r");
	if (!f) return 0;
	g_ckms_config_file_loaded = 1;

	while (fgets(line, sizeof(line), f))
	{
		char* s = trim_line(line);
		char* eq;

		if (*s == ';' || *s == '#' || *s == 0) continue;

		eq = strchr(s, '=');
		if (!eq) continue;

		*eq = 0;
		{
			char* key = trim_line(s);
			char* value = trim_line(eq + 1);

			if (!strcasecmp(key, "MaxRequests"))
				g_ckms_config.max_requests = str_to_int(value, CKMS_DEFAULT_MAX_REQUESTS);
			else if (!strcasecmp(key, "WindowMinutes"))
				g_ckms_config.window_minutes = str_to_int(value, CKMS_DEFAULT_BAN_MINUTES);
			else if (!strcasecmp(key, "RemoteEnable"))
				g_ckms_config.remote_enabled = str_to_bool(value, 0);
			else if (!strcasecmp(key, "RemoteUrl"))
				vlmcsd_snprintf(g_ckms_config.remote_url, sizeof(g_ckms_config.remote_url), "%s", value);
			else if (!strcasecmp(key, "RemoteApiKey"))
				vlmcsd_snprintf(g_ckms_config.remote_api_key, sizeof(g_ckms_config.remote_api_key), "%s", value);
			else if (!strcasecmp(key, "RemoteIPEnable"))
				g_ckms_config.remote_ip_enabled = str_to_bool(value, 0);
			else if (!strcasecmp(key, "GeoFilterEnable"))
				g_ckms_config.geo_filter_enabled = str_to_bool(value, 0);
			else if (!strcasecmp(key, "GeoAllowCountries"))
				vlmcsd_snprintf(g_ckms_config.geo_allow_countries, sizeof(g_ckms_config.geo_allow_countries), "%s", value);
			else if (!strcasecmp(key, "GeoIPDatabase"))
				vlmcsd_snprintf(g_ckms_config.geoip_database, sizeof(g_ckms_config.geoip_database), "%s", value);
			else if (!strcasecmp(key, "LogEnabled"))
				g_ckms_config.log_enabled = str_to_bool(value, 1);
			else if (!strcasecmp(key, "LogDir"))
				vlmcsd_snprintf(g_ckms_config.log_dir, sizeof(g_ckms_config.log_dir), "%s", value);
			else if (!strcasecmp(key, "LogRetentionDays"))
				g_ckms_config.log_retention_days = str_to_int(value, 30);
		}
	}

	fclose(f);
	return 1;
}

int ckms_config_file_loaded()
{
	return g_ckms_config_file_loaded;
}

int_fast8_t ckms_config_get_remote_enabled()
{
	return g_ckms_config.remote_enabled;
}

const char* ckms_config_get_remote_url()
{
	return g_ckms_config.remote_url;
}

const char* ckms_config_get_remote_api_key()
{
	return g_ckms_config.remote_api_key;
}
