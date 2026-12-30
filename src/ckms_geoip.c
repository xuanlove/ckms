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
#include <stdint.h>

#include "ckms_geoip.h"
#include "ckms_log.h"

#ifdef _WIN32
#include <windows.h>
#else
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <errno.h>
#endif

#ifdef _WIN32
typedef struct {
	HANDLE h;
	uint64_t size;
} GeoFile;
#else
typedef struct {
	int fd;
	uint64_t size;
} GeoFile;
#endif

typedef struct {
	uint32_t type;
	uint32_t size;
	uint64_t data_off;
} GeoVal;

typedef struct {
	int ready;
	GeoFile file;
	uint64_t file_size;
	uint32_t node_count;
	uint32_t record_size;
	uint32_t ip_version;
	uint32_t node_bytes;
	uint32_t ipv4_start_node;
	uint64_t tree_size;
	uint64_t data_base;
	uint64_t data_size;
} GeoDb;

static GeoDb g_geo;

/* ------------------------------------------------------------------ I/O */

static int geo_file_open(GeoFile* gf, const char* path)
{
#ifdef _WIN32
	LARGE_INTEGER sz;
	HANDLE h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED, NULL);
	if (h == INVALID_HANDLE_VALUE) return 0;
	if (!GetFileSizeEx(h, &sz) || sz.QuadPart <= 0) { CloseHandle(h); return 0; }
	gf->h = h;
	gf->size = (uint64_t)sz.QuadPart;
	return 1;
#else
	struct stat st;
	int fd = open(path, O_RDONLY);
	if (fd < 0) return 0;
	if (fstat(fd, &st) != 0 || st.st_size <= 0) { close(fd); return 0; }
	gf->fd = fd;
	gf->size = (uint64_t)st.st_size;
	return 1;
#endif
}

static void geo_file_close(GeoFile* gf)
{
#ifdef _WIN32
	if (gf->h && gf->h != INVALID_HANDLE_VALUE) CloseHandle(gf->h);
	gf->h = INVALID_HANDLE_VALUE;
#else
	if (gf->fd >= 0) close(gf->fd);
	gf->fd = -1;
#endif
	gf->size = 0;
}

static int geo_file_read(GeoFile* gf, uint64_t off, void* buf, size_t len)
{
#ifdef _WIN32
	OVERLAPPED ov;
	DWORD got = 0;
	memset(&ov, 0, sizeof(ov));
	ov.Offset = (DWORD)(off & 0xffffffffu);
	ov.OffsetHigh = (DWORD)(off >> 32);
	if (!ReadFile(gf->h, buf, (DWORD)len, &got, &ov)) {
		if (GetLastError() != ERROR_IO_PENDING) return 0;
		if (!GetOverlappedResult(gf->h, &ov, &got, TRUE)) return 0;
	}
	return got == len;
#else
	size_t done = 0;
	while (done < len) {
		ssize_t n = pread(gf->fd, (char*)buf + done, len - done, (off_t)(off + done));
		if (n < 0) {
			if (errno == EINTR) continue;
			return 0;
		}
		if (n == 0) return 0;
		done += (size_t)n;
	}
	return 1;
#endif
}

static int geo_read_at(GeoFile* gf, uint64_t off, void* buf, size_t len)
{
	if (!gf || len == 0) return 1;
	if (off > gf->size || (uint64_t)len > gf->size - off) return 0;
	return geo_file_read(gf, off, buf, len);
}

/* ------------------------------------------------------------------ MMDB decode */

typedef struct {
	uint32_t type;
	uint32_t size;
	uint64_t payload;
	int is_ptr;
	uint32_t ptr;
} GeoHdr;

static int geo_read_hdr(GeoFile* gf, uint64_t off, GeoHdr* h)
{
	uint8_t ctrl;
	uint32_t type, size;
	uint64_t p;

	memset(h, 0, sizeof(*h));
	if (!geo_read_at(gf, off, &ctrl, 1)) return 0;
	type = (ctrl >> 5) & 0x7;
	size = ctrl & 0x1f;
	p = off + 1;

	if (type == 0) { /* extended type */
		uint8_t ext;
		if (!geo_read_at(gf, p, &ext, 1)) return 0;
		p++;
		type = (uint32_t)ext + 7;
	} else if (type == 1) { /* pointer */
		uint32_t ss = (size >> 3) & 0x3;
		uint8_t b[4];
		uint32_t ptr = 0;
		size_t nbytes = (ss == 0) ? 1 : (ss == 1 ? 2 : (ss == 2 ? 3 : 4));
		if (!geo_read_at(gf, p, b, nbytes)) return 0;
		if (ss == 0) {
			ptr = ((uint32_t)(ctrl & 0x7) << 8) | b[0];
		} else if (ss == 1) {
			ptr = (((uint32_t)(ctrl & 0x7) << 16) | ((uint32_t)b[0] << 8) | b[1]) + 2048u;
		} else if (ss == 2) {
			ptr = (((uint32_t)(ctrl & 0x7) << 24) | ((uint32_t)b[0] << 16) | ((uint32_t)b[1] << 8) | b[2]) + 526336u;
		} else {
			ptr = ((uint32_t)b[0] << 24) | ((uint32_t)b[1] << 16) | ((uint32_t)b[2] << 8) | b[3];
		}
		h->is_ptr = 1;
		h->ptr = ptr;
		h->payload = p + nbytes;
		return 1;
	}

	if (size >= 29) {
		uint8_t b[3];
		if (size == 29) {
			if (!geo_read_at(gf, p, b, 1)) return 0;
			p += 1;
			size = 29u + b[0];
		} else if (size == 30) {
			if (!geo_read_at(gf, p, b, 2)) return 0;
			p += 2;
			size = 285u + (((uint32_t)b[0] << 8) | b[1]);
		} else {
			if (!geo_read_at(gf, p, b, 3)) return 0;
			p += 3;
			size = 65821u + (((uint32_t)b[0] << 16) | ((uint32_t)b[1] << 8) | b[2]);
		}
	}

	h->type = type;
	h->size = size;
	h->payload = p;
	return 1;
}

static int geo_resolve(GeoFile* gf, uint64_t off, GeoVal* v)
{
	int hops = 0;
	uint64_t cur = off;
	while (1) {
		GeoHdr h;
		if (!geo_read_hdr(gf, cur, &h)) return 0;
		if (h.is_ptr) {
			if (++hops > 8) return 0;
			if ((uint64_t)h.ptr >= g_geo.data_size) return 0;
			cur = g_geo.data_base + h.ptr;
			continue;
		}
		v->type = h.type;
		v->size = h.size;
		v->data_off = h.payload;
		return 1;
	}
}

static int geo_skip_value(GeoFile* gf, uint64_t off, int depth, uint64_t* next)
{
	GeoHdr h;
	uint64_t p;

	if (depth > 32) return 0;
	if (!geo_read_hdr(gf, off, &h)) return 0;
	if (h.is_ptr) { *next = h.payload; return 1; }
	p = h.payload;

	switch (h.type) {
		case 2: /* utf8 string */
		case 4: /* bytes */
		case 5: /* uint16 */
		case 6: /* uint32 */
		case 8: /* int32 */
		case 9: /* uint64 */
		case 10: /* uint128 */
			p += h.size;
			break;
		case 3: /* double */
			p += 8;
			break;
		case 15: /* float */
			p += 4;
			break;
		case 14: /* boolean */
			break;
		case 7: { /* map */
			uint32_t i;
			for (i = 0; i < h.size; i++) {
				uint64_t n;
				if (!geo_skip_value(gf, p, depth + 1, &n)) return 0;
				if (!geo_skip_value(gf, n, depth + 1, &p)) return 0;
			}
			*next = p;
			return 1;
		}
		case 11: { /* array */
			uint32_t i;
			for (i = 0; i < h.size; i++) {
				if (!geo_skip_value(gf, p, depth + 1, &p)) return 0;
			}
			*next = p;
			return 1;
		}
		default:
			return 0;
	}
	if (p > gf->size) return 0;
	*next = p;
	return 1;
}

static int geo_read_string(GeoFile* gf, uint64_t off, char* out, int out_size)
{
	GeoVal v;
	size_t n;

	if (!geo_resolve(gf, off, &v) || v.type != 2) return 0;
	n = v.size;
	if (out && out_size > 0) {
		if (n > (size_t)out_size - 1) n = (size_t)out_size - 1;
		if (n > 0 && !geo_read_at(gf, v.data_off, out, n)) return 0;
		out[n] = 0;
	}
	return 1;
}

static int geo_read_uint(GeoFile* gf, uint64_t off, uint64_t* out)
{
	GeoVal v;
	uint8_t b[8];
	uint64_t val = 0;
	uint32_t i;

	if (!geo_resolve(gf, off, &v)) return 0;
	if (v.type != 5 && v.type != 6 && v.type != 9 && v.type != 10) return 0;
	if (v.size > 8) return 0;
	if (v.size > 0 && !geo_read_at(gf, v.data_off, b, v.size)) return 0;
	for (i = 0; i < v.size; i++) val = (val << 8) | b[i];
	*out = val;
	return 1;
}

/* Iterate a map, extract "iso_code" (string) */
static int geo_extract_iso(GeoFile* gf, uint64_t map_off, char* iso, int iso_size)
{
	GeoVal v;
	uint64_t pos;
	uint32_t i;

	if (!geo_resolve(gf, map_off, &v) || v.type != 7) return 0;
	pos = v.data_off;
	for (i = 0; i < v.size; i++) {
		char key[64];
		GeoVal kv;
		uint64_t val_off, next_pos;
		size_t klen;

		if (!geo_resolve(gf, pos, &kv) || kv.type != 2) return 0;
		klen = kv.size < sizeof(key) - 1 ? kv.size : sizeof(key) - 1;
		if (klen > 0 && !geo_read_at(gf, kv.data_off, key, klen)) return 0;
		key[klen] = 0;

		if (!geo_skip_value(gf, pos, 0, &val_off)) return 0;
		if (!strcmp(key, "iso_code")) {
			char tmp[16];
			if (geo_read_string(gf, val_off, tmp, sizeof(tmp)) && tmp[0]) {
				vlmcsd_snprintf(iso, iso_size, "%s", tmp);
				return 1;
			}
		}
		if (!geo_skip_value(gf, val_off, 0, &next_pos)) return 0;
		pos = next_pos;
	}
	return 0;
}

/* Top-level record: prefer country.iso_code, fallback registered_country.iso_code */
static int geo_extract_record_iso(GeoFile* gf, uint64_t rec_off, char* iso, int iso_size)
{
	GeoVal v;
	uint64_t pos;
	uint32_t i;
	char iso_country[16] = {0};
	char iso_registered[16] = {0};

	if (!geo_resolve(gf, rec_off, &v) || v.type != 7) return 0;
	pos = v.data_off;
	for (i = 0; i < v.size; i++) {
		char key[64];
		GeoVal kv;
		uint64_t val_off, next_pos;
		size_t klen;

		if (!geo_resolve(gf, pos, &kv) || kv.type != 2) return 0;
		klen = kv.size < sizeof(key) - 1 ? kv.size : sizeof(key) - 1;
		if (klen > 0 && !geo_read_at(gf, kv.data_off, key, klen)) return 0;
		key[klen] = 0;

		if (!geo_skip_value(gf, pos, 0, &val_off)) return 0;
		if (!strcmp(key, "country") && !iso_country[0]) {
			geo_extract_iso(gf, val_off, iso_country, sizeof(iso_country));
		} else if (!strcmp(key, "registered_country") && !iso_registered[0]) {
			geo_extract_iso(gf, val_off, iso_registered, sizeof(iso_registered));
		}
		if (!geo_skip_value(gf, val_off, 0, &next_pos)) return 0;
		pos = next_pos;
	}

	if (iso_country[0]) {
		vlmcsd_snprintf(iso, iso_size, "%s", iso_country);
		return 1;
	}
	if (iso_registered[0]) {
		vlmcsd_snprintf(iso, iso_size, "%s", iso_registered);
		return 1;
	}
	return 0;
}

/* ------------------------------------------------------------------ Metadata */

static int geo_parse_metadata(GeoFile* gf, uint64_t meta_off)
{
	GeoVal v;
	uint64_t pos;
	uint32_t i;
	uint64_t node_count = 0, record_size = 0, ip_version = 0;

	if (!geo_resolve(gf, meta_off, &v) || v.type != 7) return 0;
	pos = v.data_off;
	for (i = 0; i < v.size; i++) {
		char key[64];
		GeoVal kv;
		uint64_t val_off, next_pos;
		size_t klen;

		if (!geo_resolve(gf, pos, &kv) || kv.type != 2) return 0;
		klen = kv.size < sizeof(key) - 1 ? kv.size : sizeof(key) - 1;
		if (klen > 0 && !geo_read_at(gf, kv.data_off, key, klen)) return 0;
		key[klen] = 0;

		if (!geo_skip_value(gf, pos, 0, &val_off)) return 0;
		if (!strcmp(key, "node_count")) geo_read_uint(gf, val_off, &node_count);
		else if (!strcmp(key, "record_size")) geo_read_uint(gf, val_off, &record_size);
		else if (!strcmp(key, "ip_version")) geo_read_uint(gf, val_off, &ip_version);

		if (!geo_skip_value(gf, val_off, 0, &next_pos)) return 0;
		pos = next_pos;
	}

	if (node_count == 0 || node_count > 0x7fffffffULL) return 0;
	if (record_size != 24 && record_size != 28 && record_size != 32) return 0;
	if (ip_version != 4 && ip_version != 6) return 0;

	g_geo.node_count = (uint32_t)node_count;
	g_geo.record_size = (uint32_t)record_size;
	g_geo.ip_version = (uint32_t)ip_version;
	g_geo.node_bytes = (uint32_t)(record_size * 2 / 8);
	g_geo.tree_size = node_count * g_geo.node_bytes;
	if (g_geo.tree_size + 16 > gf->size) return 0;
	g_geo.data_base = g_geo.tree_size + 16;
	g_geo.data_size = gf->size - g_geo.data_base;
	return 1;
}

static void geo_decode_node(const uint8_t* rec, uint32_t record_size, uint32_t* left, uint32_t* right)
{
	if (record_size == 24) {
		*left = ((uint32_t)rec[0] << 16) | ((uint32_t)rec[1] << 8) | rec[2];
		*right = ((uint32_t)rec[3] << 16) | ((uint32_t)rec[4] << 8) | rec[5];
	} else if (record_size == 28) {
		*left = (((uint32_t)rec[0] << 16) | ((uint32_t)rec[1] << 8) | rec[2])
			| (((uint32_t)rec[3] & 0xF0) << 20);
		*right = (((uint32_t)rec[3] & 0x0F) << 24)
			| ((uint32_t)rec[4] << 16) | ((uint32_t)rec[5] << 8) | rec[6];
	} else {
		*left = ((uint32_t)rec[0] << 24) | ((uint32_t)rec[1] << 16) | ((uint32_t)rec[2] << 8) | rec[3];
		*right = ((uint32_t)rec[4] << 24) | ((uint32_t)rec[5] << 16) | ((uint32_t)rec[6] << 8) | rec[7];
	}
}

static int geo_find_ipv4_start_node(uint32_t* start_out)
{
	uint32_t node = 0;
	int i;
	uint8_t rec[8];

	if (g_geo.ip_version == 4) { *start_out = 0; return 1; }
	/* IPv6 tree: IPv4 lives in ::/96, follow 96 zero (left) bits */
	for (i = 0; i < 96; i++) {
		uint32_t left, right;
		if (!geo_read_at(&g_geo.file, (uint64_t)node * g_geo.node_bytes, rec, g_geo.node_bytes)) return 0;
		geo_decode_node(rec, g_geo.record_size, &left, &right);
		if (left >= g_geo.node_count) return 0;
		node = left;
	}
	*start_out = node;
	return 1;
}

/* ------------------------------------------------------------------ Public API */

void ckms_geoip_close(void)
{
#ifdef _WIN32
	if (g_geo.ready) geo_file_close(&g_geo.file);
#else
	if (g_geo.ready) geo_file_close(&g_geo.file);
#endif
	memset(&g_geo, 0, sizeof(g_geo));
#ifndef _WIN32
	g_geo.file.fd = -1;
#else
	g_geo.file.h = INVALID_HANDLE_VALUE;
#endif
}

int ckms_geoip_is_ready(void) { return g_geo.ready; }

static int geo_open_one(const char* path)
{
	GeoFile gf;
	uint64_t tail_len, tail_off;
	uint8_t* tail = NULL;
	static const uint8_t marker[14] = { 0xAB, 0xCD, 0xEF, 'M', 'a', 'x', 'M', 'i', 'n', 'd', '.', 'c', 'o', 'm' };
	int found = 0;
	int64_t i;

#ifdef _WIN32
	gf.h = INVALID_HANDLE_VALUE;
#else
	gf.fd = -1;
#endif
	if (!geo_file_open(&gf, path)) return 0;

	tail_len = gf.size < 131072u ? gf.size : 131072u;
	tail_off = gf.size - tail_len;
	tail = (uint8_t*)malloc((size_t)tail_len);
	if (!tail) { geo_file_close(&gf); return 0; }
	if (!geo_file_read(&gf, tail_off, tail, (size_t)tail_len)) { free(tail); geo_file_close(&gf); return 0; }

	for (i = (int64_t)tail_len - (int64_t)sizeof(marker); i >= 0; i--) {
		if (memcmp(tail + i, marker, sizeof(marker)) == 0) {
			found = 1;
			break;
		}
	}
	if (found) {
		memset(&g_geo, 0, sizeof(g_geo));
		g_geo.file = gf;
		g_geo.file_size = gf.size;
		if (geo_parse_metadata(&g_geo.file, tail_off + (uint64_t)i + sizeof(marker)) &&
			geo_find_ipv4_start_node(&g_geo.ipv4_start_node))
		{
			g_geo.ready = 1;
		} else {
			memset(&g_geo, 0, sizeof(g_geo));
			geo_file_close(&gf);
		}
	}
	free(tail);
	if (!found) geo_file_close(&gf);
	if (g_geo.ready) {
		ckms_log_generic("GeoIP database loaded: %s (local MMDB)", path);
		return 1;
	}
	return 0;
}

int ckms_geoip_init(const char* db_path)
{
	static const char* const defaults[] = {
		"geoip.mmdb",
		"Merged-IP.mmdb",
		"GeoLite2-City.mmdb",
		"GeoLite2-Country.mmdb",
		"dbip-city-lite.mmdb",
		"dbip-country-lite.mmdb"
	};
	size_t i;

	ckms_geoip_close();

	if (db_path && *db_path) {
		if (geo_open_one(db_path)) return 1;
		ckms_log_generic("WARNING: GeoIP database '%s' could not be loaded", db_path);
		return 0;
	}

	for (i = 0; i < sizeof(defaults) / sizeof(defaults[0]); i++) {
		if (geo_open_one(defaults[i])) return 1;
	}
	return 0;
}

int ckms_geoip_lookup_country(uint32_t ip_net, char* out, int out_size)
{
	uint32_t ip_host;
	uint32_t node;
	uint8_t rec[8];
	uint64_t rec_off;
	int bit;

	if (!g_geo.ready || !out || out_size < 3) return 0;
	out[0] = 0;
	ip_host = ((ip_net & 0xFFu) << 24) | ((ip_net & 0xFF00u) << 8) | ((ip_net >> 8) & 0xFF00u) | ((ip_net >> 24) & 0xFFu);

	node = g_geo.ipv4_start_node;
	for (bit = 31; bit >= 0; bit--) {
		uint32_t left, right, next;
		if (!geo_read_at(&g_geo.file, (uint64_t)node * g_geo.node_bytes, rec, g_geo.node_bytes)) return 0;
		geo_decode_node(rec, g_geo.record_size, &left, &right);
		next = ((ip_host >> bit) & 1u) ? right : left;

		if (next < g_geo.node_count) {
			node = next;
			continue;
		}
		if (next == g_geo.node_count) return 0; /* empty record */
		if (next < g_geo.node_count + 16u) return 0;
		rec_off = (uint64_t)next - g_geo.node_count - 16u;
		if (rec_off >= g_geo.data_size) return 0;
		return geo_extract_record_iso(&g_geo.file, g_geo.data_base + rec_off, out, out_size);
	}
	return 0;
}
