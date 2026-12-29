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

#include "ckms_dns.h"

#ifdef _WIN32

#include <winsock2.h>
#include <ws2tcpip.h>

/* Windows has no NSS dlopen issue, use the native resolver. */
int ckms_resolve_ipv4(const char* host, uint32_t* out_addr)
{
	struct addrinfo hints;
	struct addrinfo* res = NULL;
	int rc;

	if (!host || !out_addr || !*host) return 0;
	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_INET;
	hints.ai_socktype = SOCK_STREAM;
	hints.ai_protocol = IPPROTO_TCP;

	rc = getaddrinfo(host, NULL, &hints, &res);
	if (rc != 0 || !res) return 0;
	*out_addr = ((struct sockaddr_in*)res->ai_addr)->sin_addr.s_addr;
	freeaddrinfo(res);
	return 1;
}

#else /* POSIX: self-contained resolver, never calls getaddrinfo()/NSS */

#include <unistd.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <poll.h>
#include <strings.h>

#define CKMS_DNS_MAX_SERVERS 6
#define CKMS_DNS_MAX_SEARCH  6
#define CKMS_DNS_MAX_CAND    8
#define CKMS_DNS_TIMEOUT_MS  2000
#define CKMS_DNS_ATTEMPTS    2

typedef struct {
	struct sockaddr_storage addr;
	socklen_t addrlen;
} CkmsDnsServer;

typedef struct {
	CkmsDnsServer servers[CKMS_DNS_MAX_SERVERS];
	int nserv;
	char search[CKMS_DNS_MAX_SEARCH][256];
	int nsearch;
	int ndots;
} CkmsResolvConf;

static char* dns_next_token(char** p)
{
	char* s = *p;
	char* start;

	while (*s && isspace((unsigned char)*s)) s++;
	if (!*s) { *p = s; return NULL; }
	start = s;
	while (*s && !isspace((unsigned char)*s)) s++;
	if (*s) *s++ = 0;
	*p = s;
	return start;
}

/* /etc/hosts lookup (IPv4 entries only) */
static int dns_hosts_lookup(const char* host, uint32_t* out_addr)
{
	FILE* f = fopen("/etc/hosts", "r");
	char line[512];

	if (!f) return 0;
	while (fgets(line, sizeof(line), f)) {
		char* p = strchr(line, '#');
		char* tok;
		struct in_addr in;
		int match = 0;

		if (p) *p = 0;
		p = line;
		tok = dns_next_token(&p);
		if (!tok) continue;
		if (inet_pton(AF_INET, tok, &in) != 1) continue;
		while ((tok = dns_next_token(&p)) != NULL) {
			if (!strcasecmp(tok, host)) { match = 1; break; }
		}
		if (match) {
			*out_addr = in.s_addr;
			fclose(f);
			return 1;
		}
	}
	fclose(f);
	return 0;
}

static void dns_add_server(CkmsResolvConf* cfg, const char* ipstr)
{
	CkmsDnsServer* s;
	struct in_addr v4;
	struct in6_addr v6;

	if (!cfg || !ipstr || cfg->nserv >= CKMS_DNS_MAX_SERVERS) return;
	s = &cfg->servers[cfg->nserv];
	memset(s, 0, sizeof(*s));
	if (inet_pton(AF_INET, ipstr, &v4) == 1) {
		struct sockaddr_in* sin = (struct sockaddr_in*)&s->addr;
		sin->sin_family = AF_INET;
		sin->sin_port = htons(53);
		sin->sin_addr = v4;
		s->addrlen = sizeof(struct sockaddr_in);
		cfg->nserv++;
	} else if (inet_pton(AF_INET6, ipstr, &v6) == 1) {
		struct sockaddr_in6* sin6 = (struct sockaddr_in6*)&s->addr;
		sin6->sin6_family = AF_INET6;
		sin6->sin6_port = htons(53);
		sin6->sin6_addr = v6;
		s->addrlen = sizeof(struct sockaddr_in6);
		cfg->nserv++;
	}
}

static void dns_add_search(CkmsResolvConf* cfg, const char* dom)
{
	if (!cfg || !dom || !*dom || cfg->nsearch >= CKMS_DNS_MAX_SEARCH) return;
	if (strlen(dom) >= sizeof(cfg->search[0])) return;
	vlmcsd_snprintf(cfg->search[cfg->nsearch], sizeof(cfg->search[0]), "%s", dom);
	cfg->nsearch++;
}

/* Minimal /etc/resolv.conf parser: nameserver, search/domain, options ndots */
static void dns_load_resolv_conf(CkmsResolvConf* cfg)
{
	FILE* f;
	char line[512];

	memset(cfg, 0, sizeof(*cfg));
	cfg->ndots = 1;
	f = fopen("/etc/resolv.conf", "r");
	if (!f) return;

	while (fgets(line, sizeof(line), f)) {
		char* p = line;
		char* key;
		char* tok;

		while (*p && isspace((unsigned char)*p)) p++;
		if (!*p || *p == '#' || *p == ';') continue;
		key = dns_next_token(&p);
		if (!key) continue;

		if (!strcasecmp(key, "nameserver")) {
			tok = dns_next_token(&p);
			if (tok) dns_add_server(cfg, tok);
		} else if (!strcasecmp(key, "domain") || !strcasecmp(key, "search")) {
			while ((tok = dns_next_token(&p)) != NULL)
				dns_add_search(cfg, tok);
		} else if (!strcasecmp(key, "options")) {
			while ((tok = dns_next_token(&p)) != NULL) {
				if (!strncasecmp(tok, "ndots:", 6)) {
					int v = atoi(tok + 6);
					if (v >= 0 && v <= 15) cfg->ndots = v;
				}
			}
		}
	}
	fclose(f);
}

static uint16_t dns_make_txid(void)
{
	static _TLS unsigned counter = 0;
	unsigned v;
	counter++;
	v = (unsigned)time(NULL) ^ ((unsigned)getpid() << 8) ^ (counter * 2654435761u);
	return (uint16_t)((v >> 8) ^ v);
}

static int dns_build_query(unsigned char* buf, size_t bufsize, uint16_t txid, const char* name)
{
	size_t pos = 12;
	const char* p = name;

	if (bufsize < 32) return 0;
	memset(buf, 0, 12);
	buf[0] = (unsigned char)(txid >> 8);
	buf[1] = (unsigned char)(txid & 0xff);
	buf[2] = 0x01; /* RD */
	buf[3] = 0x00;
	buf[4] = 0x00;
	buf[5] = 0x01; /* QDCOUNT = 1 */

	while (*p) {
		const char* dot = strchr(p, '.');
		size_t l = dot ? (size_t)(dot - p) : strlen(p);
		if (l == 0 || l > 63) return 0;
		if (pos + 1 + l + 5 > bufsize) return 0;
		buf[pos++] = (unsigned char)l;
		memcpy(buf + pos, p, l);
		pos += l;
		if (!dot) break;
		p = dot + 1;
	}
	buf[pos++] = 0;
	buf[pos++] = 0x00;
	buf[pos++] = 0x01; /* QTYPE A */
	buf[pos++] = 0x00;
	buf[pos++] = 0x01; /* QCLASS IN */
	return (int)pos;
}

/* Skip a DNS name (supports compression pointer) */
static int dns_skip_name(const unsigned char* msg, size_t len, size_t* pos)
{
	size_t p = *pos;
	int guard = 0;

	while (p < len && guard++ < 128) {
		unsigned char c = msg[p];
		if (c == 0) { *pos = p + 1; return 1; }
		if ((c & 0xC0) == 0xC0) {
			if (p + 1 >= len) return 0;
			*pos = p + 2;
			return 1;
		}
		if (c > 63 || p + 1 + c > len) return 0;
		p += 1 + c;
	}
	return 0;
}

/* Returns 1 = A record found, -1 = NXDOMAIN, 0 = timeout/other failure */
static int dns_query_server(const CkmsDnsServer* srv, const char* name, uint32_t* out_addr)
{
	unsigned char qbuf[512];
	unsigned char rbuf[512];
	uint16_t txid;
	int fd, qlen;
	ssize_t rlen;
	struct pollfd pfd;
	size_t pos;
	unsigned int qd, an, i;

	fd = socket(srv->addr.ss_family, SOCK_DGRAM, 0);
	if (fd < 0) return 0;

	txid = dns_make_txid();
	qlen = dns_build_query(qbuf, sizeof(qbuf), txid, name);
	if (qlen <= 0) { close(fd); return 0; }

	if (connect(fd, (const struct sockaddr*)&srv->addr, srv->addrlen) != 0) {
		close(fd);
		return 0;
	}
	if (send(fd, qbuf, (size_t)qlen, 0) != qlen) {
		close(fd);
		return 0;
	}

	pfd.fd = fd;
	pfd.events = POLLIN;
	pfd.revents = 0;
	if (poll(&pfd, 1, CKMS_DNS_TIMEOUT_MS) <= 0) {
		close(fd);
		return 0;
	}
	rlen = recv(fd, rbuf, sizeof(rbuf), 0);
	close(fd);

	if (rlen < 12) return 0;
	if (rbuf[0] != (unsigned char)(txid >> 8) || rbuf[1] != (unsigned char)(txid & 0xff)) return 0;
	if (!(rbuf[2] & 0x80)) return 0; /* not a response */
	if (rbuf[2] & 0x02) return 0;    /* truncated (no TCP fallback) */
	if ((rbuf[3] & 0x0f) != 0) {
		if ((rbuf[3] & 0x0f) == 3) return -1; /* NXDOMAIN */
		return 0; /* SERVFAIL/REFUSED: try next server */
	}

	qd = ((unsigned int)rbuf[4] << 8) | rbuf[5];
	an = ((unsigned int)rbuf[6] << 8) | rbuf[7];
	pos = 12;

	for (i = 0; i < qd; i++) {
		if (!dns_skip_name(rbuf, (size_t)rlen, &pos) || pos + 4 > (size_t)rlen) return 0;
		pos += 4;
	}
	for (i = 0; i < an; i++) {
		unsigned int type, cls, rdlen;
		if (!dns_skip_name(rbuf, (size_t)rlen, &pos) || pos + 10 > (size_t)rlen) return 0;
		type = ((unsigned int)rbuf[pos] << 8) | rbuf[pos + 1];
		cls = ((unsigned int)rbuf[pos + 2] << 8) | rbuf[pos + 3];
		rdlen = ((unsigned int)rbuf[pos + 8] << 8) | rbuf[pos + 9];
		pos += 10;
		if (pos + rdlen > (size_t)rlen) return 0;
		if (type == 1 && cls == 1 && rdlen == 4) {
			memcpy(out_addr, rbuf + pos, 4);
			return 1;
		}
		pos += rdlen;
	}
	return 0;
}

static int dns_add_candidate(char cand[][512], int max_cand, int count, const char* name, const char* suffix)
{
	char tmp[512];
	int i;

	if (count >= max_cand) return count;
	if (suffix && *suffix)
		vlmcsd_snprintf(tmp, sizeof(tmp), "%s.%s", name, suffix);
	else
		vlmcsd_snprintf(tmp, sizeof(tmp), "%s", name);

	for (i = 0; i < count; i++) {
		if (!strcasecmp(cand[i], tmp)) return count;
	}
	vlmcsd_snprintf(cand[count], 512, "%s", tmp);
	return count + 1;
}

int ckms_resolve_ipv4(const char* host, uint32_t* out_addr)
{
	char name[256];
	char cand[CKMS_DNS_MAX_CAND][512];
	int ncand = 0;
	int has_dot;
	CkmsResolvConf cfg;
	int c, attempt, s;
	size_t nlen;

	if (!host || !out_addr) return 0;
	*out_addr = 0;

	nlen = strlen(host);
	if (nlen == 0 || nlen > 253) return 0;
	memcpy(name, host, nlen + 1);
	while (nlen > 0 && name[nlen - 1] == '.') name[--nlen] = 0;
	if (nlen == 0) return 0;

	/* Numeric IPv4 literal */
	{
		struct in_addr in;
		if (inet_pton(AF_INET, name, &in) == 1) {
			*out_addr = in.s_addr;
			return 1;
		}
	}

	/* /etc/hosts */
	if (dns_hosts_lookup(name, out_addr)) return 1;

	/* Raw DNS via /etc/resolv.conf (no NSS / no libc dlopen) */
	dns_load_resolv_conf(&cfg);
	if (cfg.nserv == 0) dns_add_server(&cfg, "127.0.0.1");

	has_dot = strchr(name, '.') != NULL;
	if (has_dot) {
		ncand = dns_add_candidate(cand, CKMS_DNS_MAX_CAND, ncand, name, NULL);
		for (s = 0; s < cfg.nsearch; s++)
			ncand = dns_add_candidate(cand, CKMS_DNS_MAX_CAND, ncand, name, cfg.search[s]);
	} else {
		for (s = 0; s < cfg.nsearch; s++)
			ncand = dns_add_candidate(cand, CKMS_DNS_MAX_CAND, ncand, name, cfg.search[s]);
		ncand = dns_add_candidate(cand, CKMS_DNS_MAX_CAND, ncand, name, NULL);
	}
	if (ncand == 0) return 0;

	for (c = 0; c < ncand; c++) {
		for (attempt = 0; attempt < CKMS_DNS_ATTEMPTS; attempt++) {
			int nxdomain = 0;
			for (s = 0; s < cfg.nserv; s++) {
				int r = dns_query_server(&cfg.servers[s], cand[c], out_addr);
				if (r == 1) return 1;
				if (r == -1) { nxdomain = 1; break; }
			}
			if (nxdomain) break;
		}
	}
	return 0;
}

#endif /* _WIN32 */
