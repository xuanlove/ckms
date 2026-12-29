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
#include <time.h>

#include "ckms_acl.h"
#include "ckms_config.h"
#include "ckms_log.h"
#include "helpers.h"

#ifndef _WIN32
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <unistd.h>
#include <strings.h>
#else
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#endif

#ifdef USE_THREADS
#ifndef _WIN32
#include <pthread.h>
static pthread_mutex_t acl_mutex = PTHREAD_MUTEX_INITIALIZER;
#define ACL_LOCK() pthread_mutex_lock(&acl_mutex)
#define ACL_UNLOCK() pthread_mutex_unlock(&acl_mutex)
#else
#include <windows.h>
static CRITICAL_SECTION acl_mutex;
static int acl_mutex_init = 0;
#define ACL_LOCK() do { if (!acl_mutex_init) { InitializeCriticalSection(&acl_mutex); acl_mutex_init = 1; } EnterCriticalSection(&acl_mutex); } while(0)
#define ACL_UNLOCK() LeaveCriticalSection(&acl_mutex)
#endif
#else
#define ACL_LOCK()
#define ACL_UNLOCK()
#endif

#define MAX_ACL_ENTRIES      4096
#define MAX_RATE_ENTRIES     65536
#define MAX_AUTOBAN_ENTRIES  CKMS_MAX_AUTOBAN_ENTRIES

typedef struct {
	uint32_t ip_start;
	uint32_t ip_end;
	char     comment[256];
} AclEntry;

typedef struct {
	uint32_t ip;
	time_t   first_request;
	int      request_count;
	time_t   ban_until;
} RateEntry;

static AclEntry g_whitelist[MAX_ACL_ENTRIES];
static int      g_whitelist_count = 0;

static AclEntry g_blacklist[MAX_ACL_ENTRIES];
static int      g_blacklist_count = 0;

static AclEntry g_autoban_list[MAX_AUTOBAN_ENTRIES];
static int      g_autoban_count = 0;

static RateEntry* g_rate_table = NULL;
static int        g_rate_count = 0;
static int        g_rate_capacity = 0;

static GeoCacheEntry g_geo_cache[MAX_GEO_CACHE];
static int           g_geo_cache_count = 0;
static AnomalyEntry  g_anomaly[MAX_ANOMALY_ENTRIES];
static int           g_anomaly_count = 0;

static uint32_t ip_to_uint32(const char* ip_str)
{
	unsigned int a = 0, b = 0, c = 0, d = 0;
	if (!ip_str || !*ip_str) return 0;
	if (sscanf(ip_str, "%u.%u.%u.%u", &a, &b, &c, &d) != 4) return 0;
	if (a > 255 || b > 255 || c > 255 || d > 255) return 0;
	return (a << 24) | (b << 16) | (c << 8) | d;
}

static void ip_uint32_to_str(uint32_t ip, char* buf, int buf_size)
{
	unsigned int a = (ip >> 24) & 0xFF;
	unsigned int b = (ip >> 16) & 0xFF;
	unsigned int c = (ip >> 8) & 0xFF;
	unsigned int d = ip & 0xFF;
	vlmcsd_snprintf(buf, buf_size, "%u.%u.%u.%u", a, b, c, d);
}

static void parse_acl_line(const char* line, AclEntry* entry)
{
	char ip_part[128];
	const char* s = line;
	int i = 0;

	memset(entry, 0, sizeof(AclEntry));

	while (*s && !isspace((unsigned char)*s) && *s != ',' && *s != '\n' && *s != '\r') {
		if (i < 127) ip_part[i++] = *s;
		s++;
	}
	ip_part[i] = 0;

	const char* range = strchr(ip_part, '-');
	const char* slash = strchr(ip_part, '/');

	if (range) {
		char start[64], end[64];
		int j = 0;
		const char* p = ip_part;
		while (p < range && j < 63) start[j++] = *p++;
		start[j] = 0;
		p = range + 1;
		j = 0;
		while (*p && j < 63) end[j++] = *p++;
		end[j] = 0;
		entry->ip_start = ip_to_uint32(start);
		entry->ip_end = ip_to_uint32(end);
	} else if (slash) {
		char net[64];
		int prefix;
		int j = 0;
		const char* p = ip_part;
		while (p < slash && j < 63) net[j++] = *p++;
		net[j] = 0;
		prefix = atoi(slash + 1);
		if (prefix < 0) prefix = 0;
		if (prefix > 32) prefix = 32;
		uint32_t mask = (prefix == 0) ? 0 : (0xFFFFFFFF << (32 - prefix));
		entry->ip_start = ip_to_uint32(net) & mask;
		entry->ip_end = entry->ip_start | (~mask);
	} else {
		entry->ip_start = ip_to_uint32(ip_part);
		entry->ip_end = entry->ip_start;
	}

	while (*s && (isspace((unsigned char)*s) || *s == ',')) s++;

	if (*s && *s != '\n' && *s != '\r') {
		i = 0;
		while (*s && *s != '\n' && *s != '\r' && i < 255) {
			entry->comment[i++] = *s++;
		}
		entry->comment[i] = 0;
	}
}

static int load_acl_file(const char* filename, AclEntry* list, int* count, int max_count)
{
	FILE* f;
	char line[512];

	*count = 0;
	f = fopen(filename, "r");
	if (!f) return 0;

	while (fgets(line, sizeof(line), f) && *count < max_count) {
		const char* s = line;
		while (isspace((unsigned char)*s)) s++;
		if (*s == '#' || *s == ';' || *s == 0 || *s == '\n' || *s == '\r') continue;

		parse_acl_line(s, &list[*count]);
		if (list[*count].ip_start != 0 || list[*count].ip_end != 0) {
			(*count)++;
		}
	}
	fclose(f);
	return 1;
}

static int load_autoban_file()
{
	FILE* f = fopen("ccblacklist.txt", "r");
	if (!f) return 0;

	char line[512];
	g_autoban_count = 0;

	while (fgets(line, sizeof(line), f) && g_autoban_count < MAX_AUTOBAN_ENTRIES) {
		const char* s = line;
		while (isspace((unsigned char)*s)) s++;
		if (*s == '#' || *s == ';' || *s == 0 || *s == '\n' || *s == '\r') continue;

		parse_acl_line(s, &g_autoban_list[g_autoban_count]);
		if (g_autoban_list[g_autoban_count].ip_start != 0) {
			g_autoban_count++;
		}
	}
	fclose(f);
	return 1;
}

static void save_autoban_file()
{
	FILE* f = fopen("ccblacklist.txt", "w");
	if (!f) {
		ckms_log_generic("WARNING: Cannot write ccblacklist.txt");
		return;
	}

	for (int i = 0; i < g_autoban_count; i++) {
		char ip_str[64];
		ip_uint32_to_str(g_autoban_list[i].ip_start, ip_str, sizeof(ip_str));
		fprintf(f, "%s", ip_str);
		if (g_autoban_list[i].ip_end != g_autoban_list[i].ip_start) {
			ip_uint32_to_str(g_autoban_list[i].ip_end, ip_str, sizeof(ip_str));
			fprintf(f, "-%s", ip_str);
		}
		if (g_autoban_list[i].comment[0]) {
			fprintf(f, ", %s", g_autoban_list[i].comment);
		}
		fprintf(f, "\n");
	}
	fclose(f);
}

static int ip_matches_entry(uint32_t ip, const AclEntry* entry)
{
	return (ip >= entry->ip_start && ip <= entry->ip_end);
}

static int is_ip_in_list(uint32_t ip, const AclEntry* list, int count)
{
	for (int i = 0; i < count; i++) {
		if (ip_matches_entry(ip, &list[i])) return 1;
	}
	return 0;
}

static RateEntry* find_rate_entry(uint32_t ip)
{
	for (int i = 0; i < g_rate_count; i++) {
		if (g_rate_table[i].ip == ip) return &g_rate_table[i];
	}
	return NULL;
}

static RateEntry* add_rate_entry(uint32_t ip)
{
	if (g_rate_count >= MAX_RATE_ENTRIES) return NULL;

	if (g_rate_count >= g_rate_capacity) {
		int new_cap = g_rate_capacity == 0 ? 1024 : g_rate_capacity * 2;
		if (new_cap > MAX_RATE_ENTRIES) new_cap = MAX_RATE_ENTRIES;
		if (new_cap <= g_rate_capacity) return NULL;

		RateEntry* new_table = (RateEntry*)vlmcsd_malloc(new_cap * sizeof(RateEntry));
		if (!new_table) return NULL;
		if (g_rate_table) {
			memcpy(new_table, g_rate_table, g_rate_count * sizeof(RateEntry));
			free(g_rate_table);
		}
		g_rate_table = new_table;
		g_rate_capacity = new_cap;
	}

	g_rate_table[g_rate_count].ip = ip;
	g_rate_table[g_rate_count].first_request = time(NULL);
	g_rate_table[g_rate_count].request_count = 1;
	g_rate_table[g_rate_count].ban_until = 0;
	g_rate_count++;

	return &g_rate_table[g_rate_count - 1];
}

static void clean_expired_entries()
{
	time_t now = time(NULL);
	int i = 0;
	while (i < g_rate_count) {
		time_t age = now - g_rate_table[i].first_request;
		if (g_rate_table[i].ban_until > 0 && now >= g_rate_table[i].ban_until) {
			g_rate_table[i] = g_rate_table[g_rate_count - 1];
			g_rate_count--;
			continue;
		}
		if (age > 120) {
			g_rate_table[i] = g_rate_table[g_rate_count - 1];
			g_rate_count--;
			continue;
		}
		i++;
	}
}

static int geo_query_country(const char* ip_str, char* country, int country_size)
{
#ifdef _WIN32
	SOCKET sock = socket(AF_INET, SOCK_STREAM, 0);
	if (sock == INVALID_SOCKET) return 0;
#else
	int sock = socket(AF_INET, SOCK_STREAM, 0);
	if (sock < 0) return 0;
#endif

	struct addrinfo hints, *res;
	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_INET;
	hints.ai_socktype = SOCK_STREAM;
	if (getaddrinfo("ip-api.xuanlove.host", "80", &hints, &res) != 0 || !res) {
#ifdef _WIN32
		closesocket(sock);
#else
		close(sock);
#endif
		return 0;
	}

	struct sockaddr_in addr;
	memcpy(&addr, res->ai_addr, sizeof(addr));
	freeaddrinfo(res);

	struct timeval tv = {2, 0};
	setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (void*)&tv, sizeof(tv));
	setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, (void*)&tv, sizeof(tv));

	if (connect(sock, (struct sockaddr*)&addr, sizeof(addr)) != 0) {
#ifdef _WIN32
		closesocket(sock);
#else
		close(sock);
#endif
		return 0;
	}

	char req[512];
	int req_len = vlmcsd_snprintf(req, sizeof(req),
		"GET /?ip=%s HTTP/1.0\r\nHost: ip-api.xuanlove.host\r\nUser-Agent: CKMS/1.0\r\nConnection: close\r\n\r\n", ip_str);
	if (send(sock, req, req_len, 0) != req_len) {
#ifdef _WIN32
		closesocket(sock);
#else
		close(sock);
#endif
		return 0;
	}

	char buf[8192]; int total = 0;
	while (total < 8191) { int n = recv(sock, buf + total, 8191 - total, 0); if (n <= 0) break; total += n; }
	buf[total] = 0;
#ifdef _WIN32
	closesocket(sock);
#else
	close(sock);
#endif

	char* body = strstr(buf, "\r\n\r\n");
	if (!body) return 0;
	body += 4;

	/* Decode chunked transfer encoding if present */
	{
		char* te = buf;
		while (te < body) {
			char* hdr_end = strstr(te, "\r\n");
			if (!hdr_end) break;
			if (hdr_end - te >= 18 && !strncasecmp(te, "transfer-encoding:", 18)) {
				if (strstr(te, "chunked")) {
					char chunked_buf[8192];
					char* p = body;
					char* dst = chunked_buf;
					char* dst_end = chunked_buf + sizeof(chunked_buf) - 1;
					while (p < body + strlen(body)) {
						char* end;
						long csize = strtol(p, &end, 16);
						if (csize <= 0 || end == p) break;
						p = end;
						if (*p == '\r') p++;
						if (*p == '\n') p++;
						if (csize > dst_end - dst) csize = dst_end - dst;
						memmove(dst, p, (size_t)csize);
						dst += csize;
						p += csize;
						if (*p == '\r') p++;
						if (*p == '\n') p++;
					}
					*dst = 0;
					memmove(body - 4, buf, body - buf);
					size_t hdr_len = body - buf;
					memmove(buf + hdr_len, chunked_buf, strlen(chunked_buf) + 1);
					body = buf + hdr_len;
				}
				break;
			}
			te = hdr_end + 2;
		}
	}

	/* Extract country_code from JSON: "country_code":"XX" */
	char* cc = strstr(body, "\"country_code\"");
	if (!cc) return 0;
	cc = strchr(cc, ':');
	if (!cc) return 0;
	cc++;
	while (*cc && (*cc == ' ' || *cc == '"')) cc++;
	int i = 0;
	while (*cc && *cc != '"' && *cc != ',' && i < country_size - 1) { country[i++] = *cc; cc++; }
	country[i] = 0;
	return i;
}

/* Returns 1 and fills country_out on success, 0 on failure.
 * Takes ACL_LOCK internally and never holds it across network I/O. */
static int geo_get_country(const char* ip_str, char* country_out, int out_size)
{
	uint32_t ip_int = ip_to_uint32(ip_str);
	time_t now = time(NULL);
	int found = 0;

	/* Cache lookup */
	ACL_LOCK();
	for (int i = 0; i < g_geo_cache_count; i++) {
		if (g_geo_cache[i].ip == ip_int && (now - g_geo_cache[i].cached_at) < 3600) {
			vlmcsd_snprintf(country_out, out_size, "%s", g_geo_cache[i].country_code);
			found = 1;
			break;
		}
	}
	if (!found) {
		/* Evict old entries */
		int w = 0;
		for (int i = 0; i < g_geo_cache_count; i++) {
			if ((now - g_geo_cache[i].cached_at) < 3600) g_geo_cache[w++] = g_geo_cache[i];
		}
		g_geo_cache_count = w;
	}
	ACL_UNLOCK();
	if (found) return 1;

	/* Query API without holding the ACL lock */
	{
		char country[8] = {0};
		if (geo_query_country(ip_str, country, sizeof(country)) > 0) {
			ACL_LOCK();
			if (g_geo_cache_count < MAX_GEO_CACHE) {
				g_geo_cache[g_geo_cache_count].ip = ip_int;
				vlmcsd_snprintf(g_geo_cache[g_geo_cache_count].country_code, sizeof(g_geo_cache[0].country_code), "%s", country);
				g_geo_cache[g_geo_cache_count].cached_at = time(NULL);
				g_geo_cache_count++;
			}
			ACL_UNLOCK();
			vlmcsd_snprintf(country_out, out_size, "%s", country);
			return 1;
		}
	}
	return 0;
}

static int is_country_allowed(const char* country)
{
	if (!g_ckms_config.geo_allow_countries[0]) return 1;
	if (!country || !*country) return 1;

	char buf[256];
	char* p;
	vlmcsd_snprintf(buf, sizeof(buf), "%s", g_ckms_config.geo_allow_countries);
	p = buf;
	while (p && *p) {
		char* token = p;
		char* comma = strchr(p, ',');
		if (comma) *comma = 0;
		while (*token == ' ') token++;
		if (!strcasecmp(token, country)) return 1;
		p = comma ? comma + 1 : NULL;
	}
	return 0;
}

static void check_anomaly(const char* ip_str)
{
	uint32_t ip_int = ip_to_uint32(ip_str);
	time_t now = time(NULL);
	int log_it = 0;
	int cnt = 0;
	long elapsed = 0;

	if (!ip_int) return;

	ACL_LOCK();
	for (int i = 0; i < g_anomaly_count; i++) {
		if (g_anomaly[i].ip == ip_int) {
			g_anomaly[i].conn_count++;
			g_anomaly[i].last_seen = now;
			if (g_anomaly[i].conn_count == 50 && (now - g_anomaly[i].first_seen) < 60) {
				log_it = 1;
				cnt = g_anomaly[i].conn_count;
				elapsed = (long)(now - g_anomaly[i].first_seen);
			}
			ACL_UNLOCK();
			if (log_it) ckms_log_generic("ANOMALY: %s made %d connections in %lds", ip_str, cnt, elapsed);
			return;
		}
	}

	/* Evict old */
	{
		int w = 0;
		for (int i = 0; i < g_anomaly_count; i++) {
			if ((now - g_anomaly[i].last_seen) < 300) g_anomaly[w++] = g_anomaly[i];
		}
		g_anomaly_count = w;
	}

	if (g_anomaly_count < MAX_ANOMALY_ENTRIES) {
		g_anomaly[g_anomaly_count].ip = ip_int;
		g_anomaly[g_anomaly_count].conn_count = 1;
		g_anomaly[g_anomaly_count].first_seen = now;
		g_anomaly[g_anomaly_count].last_seen = now;
		g_anomaly_count++;
	}
	ACL_UNLOCK();
}

void ckms_acl_init()
{
	ACL_LOCK();
	memset(g_whitelist, 0, sizeof(g_whitelist));
	memset(g_blacklist, 0, sizeof(g_blacklist));
	memset(g_autoban_list, 0, sizeof(g_autoban_list));
	g_whitelist_count = 0;
	g_blacklist_count = 0;
	g_autoban_count = 0;
	g_rate_table = NULL;
	g_rate_count = 0;
	g_rate_capacity = 0;

	ckms_acl_reload();
	load_autoban_file();
	ACL_UNLOCK();
}

void ckms_acl_reload()
{
	load_acl_file("whitelist.txt", g_whitelist, &g_whitelist_count, MAX_ACL_ENTRIES);
	load_acl_file("blacklist.txt", g_blacklist, &g_blacklist_count, MAX_ACL_ENTRIES);
	ckms_log_generic("ACL reloaded: whitelist=%d entries, blacklist=%d entries",
		g_whitelist_count, g_blacklist_count);
}

void ckms_acl_cleanup()
{
	ACL_LOCK();
	if (g_rate_table) {
		free(g_rate_table);
		g_rate_table = NULL;
	}
	save_autoban_file();
	ACL_UNLOCK();
}

int ckms_acl_check(const char* ip)
{
	uint32_t ip_int;
	RateEntry* rate;
	time_t now;
	int result = CKMS_ACL_ALLOW;

	if (!ip || !*ip) return CKMS_ACL_ALLOW;

	ip_int = ip_to_uint32(ip);

	/* Anomaly detection */
	check_anomaly(ip);

	ACL_LOCK();
	clean_expired_entries();

	/* Priority: whitelist > geo > blacklist > auto-ban > rate limit.
	 * Whitelisted IPs are exempt from the GeoIP filter as well. */
	if (is_ip_in_list(ip_int, g_whitelist, g_whitelist_count)) {
		ACL_UNLOCK();
		return CKMS_ACL_ALLOW;
	}
	ACL_UNLOCK();

	/* GeoIP filter: may perform a network lookup, so it must not run while
	 * the ACL lock is held. Fail closed: unresolvable countries are blocked. */
	if (g_ckms_config.geo_filter_enabled && g_ckms_config.geo_allow_countries[0]) {
		char cc[16];
		if (!geo_get_country(ip, cc, sizeof(cc)) || !is_country_allowed(cc)) {
			ckms_log_ban(ip, "GeoIP blocked");
			return CKMS_ACL_DENY;
		}
	}

	ACL_LOCK();
	if (is_ip_in_list(ip_int, g_blacklist, g_blacklist_count)) {
		ckms_log_ban(ip, "Blacklisted");
		ACL_UNLOCK();
		return CKMS_ACL_DENY;
	}

	if (is_ip_in_list(ip_int, g_autoban_list, g_autoban_count)) {
		ACL_UNLOCK();
		return CKMS_ACL_AUTOBAN;
	}

	rate = find_rate_entry(ip_int);
	now = time(NULL);

	if (!rate) {
		rate = add_rate_entry(ip_int);
		ACL_UNLOCK();
		return CKMS_ACL_ALLOW;
	}

	if (now - rate->first_request < g_ckms_config.window_minutes * 60) {
		rate->request_count++;
		if (rate->request_count > g_ckms_config.max_requests) {
			ckms_acl_add_autoban(ip);
			rate->ban_until = now + g_ckms_config.window_minutes * 60;
			ckms_log_ban(ip, "Rate limit exceeded - auto banned");
			result = CKMS_ACL_AUTOBAN;
		}
	} else {
		rate->first_request = now;
		rate->request_count = 1;
	}

	ACL_UNLOCK();
	return result;
}

void ckms_acl_add_autoban(const char* ip)
{
	uint32_t ip_int = ip_to_uint32(ip);
	if (ip_int == 0) return;

	if (g_autoban_count >= MAX_AUTOBAN_ENTRIES) return;

	for (int i = 0; i < g_autoban_count; i++) {
		if (g_autoban_list[i].ip_start == ip_int) return;
	}

	time_t now = time(NULL);
	g_autoban_list[g_autoban_count].ip_start = ip_int;
	g_autoban_list[g_autoban_count].ip_end = ip_int;
	vlmcsd_snprintf(g_autoban_list[g_autoban_count].comment, sizeof(g_autoban_list[0].comment),
		"Auto-banned %s", ctime(&now));
	g_autoban_count++;

	save_autoban_file();
}

void ckms_acl_clear_autoban()
{
	ACL_LOCK();
	g_autoban_count = 0;
	save_autoban_file();
	ACL_UNLOCK();
}

int ckms_acl_is_autobanned(const char* ip)
{
	uint32_t ip_int = ip_to_uint32(ip);
	ACL_LOCK();
	int result = is_ip_in_list(ip_int, g_autoban_list, g_autoban_count);
	ACL_UNLOCK();
	return result;
}

void ckms_acl_set_remote_whitelist(const char* data)
{
	if (!data) return;
	ACL_LOCK();
	g_whitelist_count = 0;
	{
		char* buf = vlmcsd_strdup(data);
		char* p = buf;
		while (p && *p && g_whitelist_count < MAX_ACL_ENTRIES) {
			char* nl = strchr(p, '\n');
			char* line = p;
			if (nl) *nl = 0;
			while (isspace((unsigned char)*line)) line++;
			if (*line && *line != '#') {
				parse_acl_line(line, &g_whitelist[g_whitelist_count]);
				if (g_whitelist[g_whitelist_count].ip_start != 0)
					g_whitelist_count++;
			}
			p = nl ? nl + 1 : NULL;
		}
		free(buf);
	}
	ACL_UNLOCK();
}

void ckms_acl_set_remote_blacklist(const char* data)
{
	if (!data) return;
	ACL_LOCK();
	g_blacklist_count = 0;
	{
		char* buf = vlmcsd_strdup(data);
		char* p = buf;
		while (p && *p && g_blacklist_count < MAX_ACL_ENTRIES) {
			char* nl = strchr(p, '\n');
			char* line = p;
			if (nl) *nl = 0;
			while (isspace((unsigned char)*line)) line++;
			if (*line && *line != '#') {
				parse_acl_line(line, &g_blacklist[g_blacklist_count]);
				if (g_blacklist[g_blacklist_count].ip_start != 0)
					g_blacklist_count++;
			}
			p = nl ? nl + 1 : NULL;
		}
		free(buf);
	}
	ACL_UNLOCK();
}

/* Write newline-separated auto-banned IP tokens (the part before ',' on each
 * ccblacklist.txt line) into out and return bytes written.
 * The old implementation used a fixed 4 KB buffer, so only ~76 entries were
 * reported via heartbeat; now the caller supplies a buffer sized for all
 * MAX_AUTOBAN_ENTRIES entries and comments are stripped. */
int ckms_acl_get_ccblacklist(char* out, int out_size)
{
	int offset = 0;

	if (!out || out_size <= 0) return 0;
	out[0] = 0;

	/* Read from file directly */
	FILE* f = fopen("ccblacklist.txt", "r");
	if (f) {
		char line[512];
		int entries = 0;
		while (fgets(line, sizeof(line), f) && entries < MAX_AUTOBAN_ENTRIES) {
			char* s = line;
			char* p;
			size_t tok_len;
			p = strchr(line, '\n'); if (p) *p = 0;
			p = strchr(line, '\r'); if (p) *p = 0;
			p = strchr(line, ',');  if (p) *p = 0;
			while (*s == ' ' || *s == '\t') s++;
			if (!*s || *s == '#' || *s == ';') continue;
			tok_len = strlen(s);
			if (offset + (int)tok_len + 2 > out_size) break;
			memcpy(out + offset, s, tok_len);
			offset += (int)tok_len;
			out[offset++] = '\n';
			out[offset] = 0;
			entries++;
		}
		fclose(f);
		return offset;
	}

	/* Fallback to memory */
	ACL_LOCK();
	{
		int i;
		for (i = 0; i < g_autoban_count; i++) {
			char ip_str[64];
			int len;
			ip_uint32_to_str(g_autoban_list[i].ip_start, ip_str, sizeof(ip_str));
			len = (int)strlen(ip_str);
			if (offset + len + 2 > out_size) break;
			memcpy(out + offset, ip_str, len);
			offset += len;
			out[offset++] = '\n';
			out[offset] = 0;
		}
	}
	ACL_UNLOCK();
	return offset;
}
