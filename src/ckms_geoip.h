#ifndef CKMS_GEOIP_H
#define CKMS_GEOIP_H

#ifndef CONFIG
#define CONFIG "config.h"
#endif
#include CONFIG

#include "types.h"

/* Local GeoIP database (MaxMind MMDB format: GeoLite2-Country/City,
 * DB-IP Country/City Lite). No external HTTP API is used. */

/* Open database. If db_path is NULL/empty, searches the working directory for
 * geoip.mmdb, GeoLite2-City.mmdb, GeoLite2-Country.mmdb, dbip-city-lite.mmdb,
 * dbip-country-lite.mmdb.
 * Returns 1 on success. */
int ckms_geoip_init(const char* db_path);

void ckms_geoip_close(void);

/* Returns 1 if a database is loaded and usable. */
int ckms_geoip_is_ready(void);

/* Look up ISO 3166-1 alpha-2 country code (e.g. "CN") for an IPv4 address
 * given in network byte order. Returns 1 on success, 0 if not found. */
int ckms_geoip_lookup_country(uint32_t ip_net, char* out, int out_size);

#endif
