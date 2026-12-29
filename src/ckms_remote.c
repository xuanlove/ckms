#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif

#ifndef CONFIG
#define CONFIG "config.h"
#endif
#include CONFIG

/* CKMS_HAVE_SSL is controlled by the build system. TLS support is enabled by
 * default in all builds (HAVE_SSL ?= 1); set HAVE_SSL=0 only to explicitly
 * build a TLS-less binary (http:// RemoteUrl only). */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <time.h>

#ifndef _WIN32
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <errno.h>
#include <strings.h>
#else
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <windows.h>
#endif

#ifdef USE_THREADS
#ifndef _WIN32
#include <pthread.h>
#endif
#endif

#ifdef CKMS_HAVE_SSL
#include <openssl/ssl.h>
#include <openssl/err.h>
#endif

#include "ckms_remote.h"
#include "ckms_config.h"
#include "ckms_acl.h"
#include "ckms_log.h"
#include "helpers.h"
#include "crypto.h"

#ifndef _WIN32
typedef int ckms_sock_t;
#define CKMS_INVALID_SOCK (-1)
#define ckms_closesock(s) close(s)
#else
typedef SOCKET ckms_sock_t;
#define CKMS_INVALID_SOCK INVALID_SOCKET
#define ckms_closesock(s) closesocket(s)
#endif

static time_t g_last_heartbeat = 0;
static time_t g_last_sync = 0;
static volatile int g_remote_running = 0;

#ifdef CKMS_HAVE_SSL
static SSL_CTX* g_ssl_ctx = NULL;
#endif

#ifdef USE_THREADS
#ifndef _WIN32
static pthread_t g_thread;
static void* thread_main(void* arg);
#else
static HANDLE g_thread;
static DWORD WINAPI thread_main(LPVOID arg);
#endif
#endif

#ifdef CKMS_HAVE_SSL
static int ssl_global_init()
{
#ifdef _WIN32
	/* One-time init on Windows via static variable */
	static int initialized = 0;
	if (initialized) return 1;
	SSL_library_init();
	SSL_load_error_strings();
	OpenSSL_add_all_algorithms();
	initialized = 1;
#endif
	if (!g_ssl_ctx) {
		g_ssl_ctx = SSL_CTX_new(TLS_client_method());
		if (!g_ssl_ctx) return 0;
		SSL_CTX_set_verify(g_ssl_ctx, SSL_VERIFY_NONE, NULL);
		SSL_CTX_set_mode(g_ssl_ctx, SSL_MODE_AUTO_RETRY);
	}
	return 1;
}
#endif

static ckms_sock_t http_connect(const char* host, int port)
{
	ckms_sock_t sock = socket(AF_INET, SOCK_STREAM, 0);
	if (sock == CKMS_INVALID_SOCK) return CKMS_INVALID_SOCK;

	char port_str[16];
	vlmcsd_snprintf(port_str, sizeof(port_str), "%d", port);

	struct addrinfo hints, *res;
	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_INET;
	hints.ai_socktype = SOCK_STREAM;

	{
		int gai = getaddrinfo(host, port_str, &hints, &res);
		if (gai != 0 || !res) {
#ifdef _WIN32
			ckms_log_generic("ERROR: Remote: cannot resolve host %s (%s)", host, gai_strerrorA(gai));
#else
			ckms_log_generic("ERROR: Remote: cannot resolve host %s (%s)", host, gai_strerror(gai));
#endif
			ckms_closesock(sock);
			return CKMS_INVALID_SOCK;
		}
	}

	struct sockaddr_in addr;
	memcpy(&addr, res->ai_addr, sizeof(addr));
	freeaddrinfo(res);

#ifdef _WIN32
	int timeout = 5000;
	setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char*)&timeout, sizeof(timeout));
	setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, (const char*)&timeout, sizeof(timeout));
#else
	struct timeval tv = {5, 0};
	setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
#endif

	if (connect(sock, (struct sockaddr*)&addr, sizeof(addr)) != 0) {
#ifdef _WIN32
		ckms_log_generic("ERROR: Remote: cannot connect to %s:%d (WSA error %d)", host, port, WSAGetLastError());
#else
		ckms_log_generic("ERROR: Remote: cannot connect to %s:%d: %s", host, port, strerror(errno));
#endif
		ckms_closesock(sock);
		return CKMS_INVALID_SOCK;
	}

	return sock;
}

static void http_close(ckms_sock_t sock)
{
	ckms_closesock(sock);
}

/* Send/receive abstraction for both plain and TLS sockets */
typedef struct {
	ckms_sock_t sock;
#ifdef CKMS_HAVE_SSL
	SSL* ssl;
#endif
} HttpConn;

static int conn_send(HttpConn* conn, const char* data, int len)
{
#ifdef CKMS_HAVE_SSL
	if (conn->ssl) return SSL_write(conn->ssl, data, len);
#endif
	return (int)send(conn->sock, data, (size_t)len, 0);
}

static int conn_recv(HttpConn* conn, char* buf, int bufsize)
{
#ifdef CKMS_HAVE_SSL
	if (conn->ssl) return SSL_read(conn->ssl, buf, bufsize);
#endif
	return (int)recv(conn->sock, buf, bufsize, 0);
}

static void conn_close(HttpConn* conn)
{
#ifdef CKMS_HAVE_SSL
	if (conn->ssl) {
		SSL_shutdown(conn->ssl);
		SSL_free(conn->ssl);
		conn->ssl = NULL;
	}
#endif
	if (conn->sock != CKMS_INVALID_SOCK) {
		http_close(conn->sock);
		conn->sock = CKMS_INVALID_SOCK;
	}
}

/* ---- CKMS request signing (HMAC-SHA256) ----
 * vlmcsd's Sha256Hmac() is hardwired to 16-byte keys (KMS protocol) and cannot
 * be used here because API keys are 32 ASCII characters. We build a standard
 * HMAC-SHA256 from the one-shot Sha256() primitive instead, so that the result
 * matches PHP's hash_hmac('sha256', "path|nonce|timestamp", $api_key). */

static void ckms_bytes_to_hex(const BYTE* in, int len, char* out)
{
	static const char hex[] = "0123456789abcdef";
	int i;
	for (i = 0; i < len; i++) {
		out[i * 2] = hex[(in[i] >> 4) & 0xF];
		out[i * 2 + 1] = hex[in[i] & 0xF];
	}
	out[len * 2] = 0;
}

static void ckms_hmac_sha256_hex(const char* key, const char* msg, char* hex_out)
{
	BYTE kblock[64];
	BYTE inner_hash[32];
	BYTE inner_in[64 + 1024];
	BYTE outer_in[64 + 32];
	BYTE hmac[32];
	size_t klen = strlen(key);
	size_t mlen = strlen(msg);
	int i;

	memset(kblock, 0, sizeof(kblock));
	if (klen > 64) {
		Sha256((BYTE*)key, (DWORD)klen, kblock);
	} else {
		memcpy(kblock, key, klen);
	}
	if (mlen > 1024) mlen = 1024;

	for (i = 0; i < 64; i++) inner_in[i] = (BYTE)(kblock[i] ^ 0x36);
	memcpy(inner_in + 64, msg, mlen);
	Sha256(inner_in, (DWORD)(64 + mlen), inner_hash);

	for (i = 0; i < 64; i++) outer_in[i] = (BYTE)(kblock[i] ^ 0x5c);
	memcpy(outer_in + 64, inner_hash, 32);
	Sha256(outer_in, 64 + 32, hmac);

	ckms_bytes_to_hex(hmac, 32, hex_out);
}

static void ckms_make_nonce(char* buf, size_t size)
{
	unsigned long a = (unsigned long)time(NULL);
	unsigned long b = (unsigned long)rand();
	unsigned long c;
#ifdef _WIN32
	c = (unsigned long)GetCurrentProcessId();
#else
	c = (unsigned long)getpid();
#endif
	a ^= c * 2654435761UL;
	b ^= (a >> 7) * 40503UL;
	vlmcsd_snprintf(buf, size, "%08lx%08lx", a & 0xFFFFFFFFUL, b & 0xFFFFFFFFUL);
}

/* Case-insensitive check whether an HTTP header block (headers..headers_end)
 * contains "Transfer-Encoding: chunked". */
static int headers_are_chunked(const char* headers, const char* headers_end)
{
	const char* p = headers;
	while (p < headers_end) {
		const char* eol = strstr(p, "\r\n");
		if (!eol || eol > headers_end) eol = headers_end;
		if (eol - p >= 18 && !strncasecmp(p, "transfer-encoding:", 18)) {
			const char* v = p + 18;
			while (v < eol && (*v == ' ' || *v == '\t')) v++;
			if (eol - v >= 7 && !strncasecmp(v, "chunked", 7)) return 1;
		}
		if (eol >= headers_end) break;
		p = eol + 2;
	}
	return 0;
}

/* Decode HTTP chunked transfer encoding in place (body must be NUL terminated). */
static void decode_chunked_inplace(char* body)
{
	char* p = body;
	char* dst = body;
	size_t limit = strlen(body);

	while ((size_t)(p - body) < limit) {
		char* end;
		long csize = strtol(p, &end, 16);
		size_t n, avail;
		if (csize <= 0 || end == p) break;
		p = end;
		while (*p && *p != '\n') p++; /* skip optional chunk extension and CRLF */
		if (*p == '\n') p++;
		if ((size_t)(p - body) > limit) break;
		avail = limit - (size_t)(p - body);
		n = (size_t)csize;
		if (n > avail) n = avail;
		memmove(dst, p, n);
		dst += n;
		p += n;
		if (*p == '\r') p++;
		if (*p == '\n') p++;
	}
	*dst = 0;
}

static void trim_trailing_ws(char* s)
{
	size_t len = strlen(s);
	while (len > 0 && (s[len - 1] == '\r' || s[len - 1] == '\n' || s[len - 1] == ' ' || s[len - 1] == '\t'))
		s[--len] = 0;
}

static int http_do(const char* method, const char* url_path, const char* body, char* resp, int resp_size)
{
	const char* api_url = ckms_config_get_remote_url();
	if (!api_url || !*api_url) return -1;

	char host[256], path[1024];
	int port = 80, use_tls = 0;

	const char* p = api_url;
	if (strncmp(p, "https://", 8) == 0) { p += 8; port = 443; use_tls = 1; }
	else if (strncmp(p, "http://", 7) == 0) p += 7;

#ifndef CKMS_HAVE_SSL
	/* https:// requires a build with TLS support. Fail fast with a clear
	 * message instead of silently sending plaintext to port 443. */
	if (use_tls) {
		static int warned_no_tls = 0;
		if (!warned_no_tls) {
			warned_no_tls = 1;
			ckms_log_generic("ERROR: RemoteUrl uses https:// but this binary was built WITHOUT TLS support (HAVE_SSL=0). Use an http:// URL or rebuild without HAVE_SSL=0 (TLS is enabled by default, requires OpenSSL).");
		}
		return -1;
	}
#endif

	const char* slash = strchr(p, '/');
	/* url_path is always relative (e.g. "heartbeat.php"); strip any leading
	 * slashes so the base path from RemoteUrl is preserved:
	 *   http://host/ckms/web/api/ + heartbeat.php
	 *     -> /ckms/web/api/heartbeat.php */
	while (url_path && *url_path == '/') url_path++;
	if (slash) {
		int hl = (int)(slash - p);
		if (hl > 255) hl = 255;
		memcpy(host, p, hl); host[hl] = 0;
		/* Remove trailing / from base path if present */
		int slen = (int)strlen(slash);
		while (slen > 0 && slash[slen-1] == '/') slen--;
		vlmcsd_snprintf(path, sizeof(path), "%.*s/%s", slen, slash, url_path ? url_path : "");
	} else {
		vlmcsd_snprintf(host, sizeof(host), "%s", p);
		vlmcsd_snprintf(path, sizeof(path), "/%s", url_path ? url_path : "");
	}

	const char* colon = strchr(host, ':');
	if (colon) {
		port = atoi(colon + 1);
		*((char*)colon) = 0;
		if (port == 443) use_tls = 1;
	}

	HttpConn conn;
	conn.sock = CKMS_INVALID_SOCK;
#ifdef CKMS_HAVE_SSL
	conn.ssl = NULL;
#endif

#ifdef CKMS_HAVE_SSL
	if (use_tls && !ssl_global_init()) {
		ckms_log_generic("Remote: SSL init failed, falling back to plain HTTP");
		return -1;
	}
#endif

	conn.sock = http_connect(host, port);
	if (conn.sock == CKMS_INVALID_SOCK) return -1;

#ifdef CKMS_HAVE_SSL
	if (use_tls) {
		SSL* ssl = SSL_new(g_ssl_ctx);
		if (!ssl) { conn_close(&conn); return -1; }
		SSL_set_fd(ssl, conn.sock);
		SSL_set_tlsext_host_name(ssl, host);
		SSL_set_options(ssl, SSL_OP_NO_SSLv2 | SSL_OP_NO_SSLv3);
		if (SSL_connect(ssl) <= 0) {
			unsigned long ssl_err = ERR_get_error();
			char tls_msg[256];
			if (ssl_err) ERR_error_string_n(ssl_err, tls_msg, sizeof(tls_msg));
			else vlmcsd_snprintf(tls_msg, sizeof(tls_msg), "connection closed during TLS handshake");
			ckms_log_generic("ERROR: Remote TLS handshake with %s:%d failed: %s", host, port, tls_msg);
			SSL_free(ssl);
			conn_close(&conn);
			return -1;
		}
		conn.ssl = ssl;
	}
#endif

	const char* api_key = ckms_config_get_remote_api_key();

	/* Sign the request: HMAC-SHA256("path|nonce|timestamp", api_key).
	 * The server (web/api PHP endpoints) verifies the signature and rejects
	 * stale timestamps, which prevents replay attacks. */
	char nonce[33], timestamp_str[24], signature[65];
	{
		char sig_input[1280];
		ckms_make_nonce(nonce, sizeof(nonce));
		vlmcsd_snprintf(timestamp_str, sizeof(timestamp_str), "%ld", (long)time(NULL));
		vlmcsd_snprintf(sig_input, sizeof(sig_input), "%s|%s|%s", path, nonce, timestamp_str);
		ckms_hmac_sha256_hex(api_key ? api_key : "", sig_input, signature);
	}

	/* Size the request buffer from the body so large heartbeats (many
	 * auto-banned IPs) are never truncated. */
	int http_buf_size = body ? ((int)strlen(body) + 4096) : 4096;
	char* request = (char*)vlmcsd_malloc((size_t)http_buf_size);
	if (!request) { conn_close(&conn); return -1; }
	int req_len;

	if (body) {
		req_len = vlmcsd_snprintf(request, (size_t)http_buf_size,
			"%s %s HTTP/1.0\r\n"
			"Host: %s\r\n"
			"X-Api-Key: %s\r\n"
			"X-Nonce: %s\r\n"
			"X-Timestamp: %s\r\n"
			"X-Signature: %s\r\n"
			"Content-Type: application/json\r\n"
			"Content-Length: %d\r\n"
			"Connection: close\r\n"
			"\r\n"
			"%s",
			method, path, host, api_key, nonce, timestamp_str, signature, (int)strlen(body), body);
	} else {
		req_len = vlmcsd_snprintf(request, (size_t)http_buf_size,
			"%s %s HTTP/1.0\r\n"
			"Host: %s\r\n"
			"X-Api-Key: %s\r\n"
			"X-Nonce: %s\r\n"
			"X-Timestamp: %s\r\n"
			"X-Signature: %s\r\n"
			"Connection: close\r\n"
			"\r\n",
			method, path, host, api_key, nonce, timestamp_str, signature);
	}

	if (conn_send(&conn, request, req_len) != req_len) {
		ckms_log_generic("ERROR: Remote: failed to send %s %s request to %s:%d", method, path, host, port);
		free(request);
		conn_close(&conn);
		return -1;
	}

	char* rbuf = (char*)vlmcsd_malloc(65536);
	int total = 0;
	while (total < 65535) {
		int n = conn_recv(&conn, rbuf + total, 65535 - total);
		if (n <= 0) break;
		total += n;
	}
	rbuf[total] = 0;
	conn_close(&conn);
	free(request);

	char* body_start = strstr(rbuf, "\r\n\r\n");
	if (body_start) {
		/* Cloudflare/PHP may send chunked responses; decode before parsing */
		int is_chunked = headers_are_chunked(rbuf, body_start);
		body_start += 4;
		if (is_chunked) decode_chunked_inplace(body_start);
		trim_trailing_ws(body_start);
		if (resp && resp_size > 0) {
			int copy = (int)strlen(body_start);
			if (copy >= resp_size) copy = resp_size - 1;
			memcpy(resp, body_start, copy);
			resp[copy] = 0;
		}
	}

	/* CKMS: check the HTTP status so errors (401/403/404/5xx or a broken
	 * connection) become visible in the log instead of failing silently. */
	{
		int http_status = 0;
		if (strncmp(rbuf, "HTTP/", 5) == 0) {
			const char* sp = strchr(rbuf, ' ');
			if (sp) http_status = atoi(sp + 1);
		}
		if (http_status == 0) {
			ckms_log_generic("WARNING: Remote %s %s -> no valid HTTP response (connection closed or TLS failure)", method, path);
			free(rbuf);
			return -1;
		}
		if (http_status < 200 || http_status >= 300) {
			char snippet[121];
			int sn = 0;
			const char* bs = body_start ? body_start : "";
			while (*bs && *bs != '\r' && *bs != '\n' && sn < 120) snippet[sn++] = *bs++;
			snippet[sn] = 0;
			ckms_log_generic("WARNING: Remote %s %s -> HTTP %d %s", method, path, http_status, snippet);
			free(rbuf);
			return -1;
		}
	}

	free(rbuf);
	return 0;
}

static int fetch_url_body(const char* host, const char* path, char* buf, int bufsize)
{
	ckms_sock_t sock = http_connect(host, 80);
	if (sock == CKMS_INVALID_SOCK) return 0;

	char req[1024];
	int req_len = vlmcsd_snprintf(req, sizeof(req),
		"GET %s HTTP/1.0\r\nHost: %s\r\nUser-Agent: CKMS/1.0\r\nConnection: close\r\n\r\n",
		path ? path : "/", host);
	if (send(sock, req, req_len, 0) != req_len) { ckms_closesock(sock); return 0; }

	int total = 0;
	while (total < bufsize - 1) {
		int n = recv(sock, buf + total, bufsize - 1 - total, 0);
		if (n <= 0) break;
		total += n;
	}
	buf[total] = 0;
	ckms_closesock(sock);

	char* body = strstr(buf, "\r\n\r\n");
	if (!body) return 0;
	body += 4;

	/* Decode chunked transfer encoding if present, then trim trailing whitespace */
	if (headers_are_chunked(buf, body - 4)) decode_chunked_inplace(body);
	trim_trailing_ws(body);
	memmove(buf, body, strlen(body) + 1);

	int body_len = (int)strlen(buf);
	if (body_len > 0 && body_len < bufsize)
		return body_len;
	return 0;
}

static char* get_remote_ip()
{
	static char ip_buf[64];
	char resp[4096];

	if (fetch_url_body("ip.xuanlove.host", "/", resp, sizeof(resp)) > 0) {
		/* Validate it looks like an IP */
		resp[63] = 0;
		unsigned int a,b,c,d;
		if (sscanf(resp, "%u.%u.%u.%u", &a, &b, &c, &d) == 4) {
			vlmcsd_snprintf(ip_buf, sizeof(ip_buf), "%s:1688", resp);
			return ip_buf;
		}
	}

	if (fetch_url_body("ip.3322.net", "/", resp, sizeof(resp)) > 0) {
		resp[63] = 0;
		unsigned int a,b,c,d;
		if (sscanf(resp, "%u.%u.%u.%u", &a, &b, &c, &d) == 4) {
			vlmcsd_snprintf(ip_buf, sizeof(ip_buf), "%s:1688", resp);
			return ip_buf;
		}
	}

	return NULL;
}

static void send_heartbeat()
{
	const int ccbl_buf_size = CKMS_MAX_AUTOBAN_ENTRIES * 64 + 64;
	char* ccbl = (char*)vlmcsd_malloc((size_t)ccbl_buf_size);
	char my_addr[256] = "127.0.0.2:1688";
	int have_remote_ip = 0;

	ckms_acl_get_ccblacklist(ccbl, ccbl_buf_size);

	/* Try remote IP first if enabled */
	if (g_ckms_config.remote_ip_enabled) {
		char* rip = get_remote_ip();
		if (rip) {
			vlmcsd_snprintf(my_addr, sizeof(my_addr), "%s", rip);
			have_remote_ip = 1;
		}
	}

	/* Fall back to local interface enumeration */
	if (!have_remote_ip) {
	{
#ifdef _WIN32
		ULONG bufLen = 16384;
		PIP_ADAPTER_ADDRESSES adapters = (PIP_ADAPTER_ADDRESSES)vlmcsd_malloc(bufLen);
		if (adapters) {
			DWORD ret = GetAdaptersAddresses(AF_INET, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER, NULL, adapters, &bufLen);
			if (ret == NO_ERROR) {
				PIP_ADAPTER_ADDRESSES a = adapters;
				while (a && my_addr[0] == '1') {
					if (a->OperStatus == IfOperStatusUp && a->IfType != IF_TYPE_SOFTWARE_LOOPBACK) {
						PIP_ADAPTER_UNICAST_ADDRESS ua = a->FirstUnicastAddress;
						while (ua) {
							if (ua->Address.lpSockaddr->sa_family == AF_INET) {
								struct sockaddr_in* sin = (struct sockaddr_in*)ua->Address.lpSockaddr;
								char* p = inet_ntoa(sin->sin_addr);
								unsigned int b = 0;
								sscanf(p, "%u.", &b);
								if (b != 127) {
									vlmcsd_snprintf(my_addr, sizeof(my_addr), "%s:1688", p);
									break;
								}
							}
							ua = ua->Next;
						}
					}
					a = a->Next;
				}
			}
			free(adapters);
		}
#else
		struct ifaddrs *ifaddr, *ifa;
		if (getifaddrs(&ifaddr) == 0) {
			for (ifa = ifaddr; ifa; ifa = ifa->ifa_next) {
				if (!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET) continue;
				if (ifa->ifa_flags & IFF_LOOPBACK) continue;
				if (!(ifa->ifa_flags & IFF_UP)) continue;
				struct sockaddr_in *sin = (struct sockaddr_in*)ifa->ifa_addr;
				unsigned char* bytes = (unsigned char*)&sin->sin_addr.s_addr;
				if (bytes[0] == 127) continue;
				char ip_str[INET_ADDRSTRLEN];
				if (inet_ntop(AF_INET, &sin->sin_addr, ip_str, sizeof(ip_str)))
					vlmcsd_snprintf(my_addr, sizeof(my_addr), "%s:1688", ip_str);
				break;
			}
		freeifaddrs(ifaddr);
	}
#endif
	}
	}

	if (g_ckms_config.remote_ip_enabled) {
		ckms_log_generic("RemoteIP: using %s", my_addr);
	}

	int cc_total = (int)strlen(ccbl) + 1;
	int cc_alloc = cc_total * 2 + 16384;
	char* ccbl_escaped = (char*)vlmcsd_malloc((size_t)cc_alloc);
	char* w = ccbl_escaped;
	char* w_end = ccbl_escaped + cc_alloc - 1;

	*w++ = '[';
	if (*ccbl) {
		/* Manual line splitting (strtok is not thread-safe and the KMS
		 * connection threads share this process) */
		char* buf = vlmcsd_strdup(ccbl);
		char* p = buf;
		int first = 1;
		while (p && *p) {
			char* nl = strchr(p, '\n');
			const char* t = p;
			if (nl) *nl = 0;
			while (*t && isspace((unsigned char)*t)) t++;
			if (*t) {
				if (!first && w < w_end) *w++ = ',';
				if (w < w_end) *w++ = '"';
				while (*t && *t != '\r' && *t != '\n' && w + 2 < w_end) {
					if (*t == '"' || *t == '\\') *w++ = '\\';
					*w++ = *t++;
				}
				if (w < w_end) *w++ = '"';
				first = 0;
			}
			p = nl ? nl + 1 : NULL;
		}
		free(buf);
	}
	if (w < w_end) *w++ = ']';
	*w = 0;

	{
		size_t body_size = strlen(ccbl_escaped) + strlen(my_addr) + 256;
		char* body = (char*)vlmcsd_malloc(body_size);
		if (body) {
			vlmcsd_snprintf(body, body_size,
				"{\"version\":\"" CKMS_VERSION "\",\"listen_addr\":\"%s\",\"blocked_ips\":%s}",
				my_addr, ccbl_escaped);

			if (http_do("POST", "heartbeat.php", body, NULL, 0) != 0) {
				ckms_log_generic("WARNING: Heartbeat NOT delivered - the server will be shown offline in the panel (see the HTTP/TLS error above)");
			} else {
				static int logged_ok = 0;
				if (!logged_ok) {
					logged_ok = 1;
					ckms_log_generic("Remote: heartbeat delivered successfully (server should show online in the panel)");
				}
			}
			free(body);
		}
	}
	free(ccbl_escaped);
	free(ccbl);
}

/* Extract string value for a JSON key from a flat JSON object.
 * e.g. json={"key":"value","k2":"v2"}, key="key" → fills buf with "value" */
static int json_get_string(const char* json, const char* key, char* buf, int bufsize)
{
	char search[128];
	vlmcsd_snprintf(search, sizeof(search), "\"%s\"", key);
	const char* p = strstr(json, search);
	if (!p) return 0;
	p += strlen(search);
	while (*p && (*p == ':' || *p == ' ' || *p == '\t')) p++;
	if (*p != '\"') return 0;
	p++;
	int i = 0;
	while (*p && *p != '\"' && i < bufsize - 1) {
		if (*p == '\\' && *(p+1)) {
			p++;
			switch (*p) {
				case 'n': buf[i++] = '\n'; break;
				case 'r': buf[i++] = '\r'; break;
				case 't': buf[i++] = '\t'; break;
				case 'b': buf[i++] = '\b'; break;
				case 'f': buf[i++] = '\f'; break;
				case '\\': buf[i++] = '\\'; break;
				case '\"': buf[i++] = '\"'; break;
				case '/':  buf[i++] = '/'; break;
				case 'u': {
					/* \uXXXX -> UTF-8 (surrogate pairs supported).
					 * PHP's json_encode escapes non-ASCII characters
					 * as \uXXXX unless JSON_UNESCAPED_UNICODE is used. */
					unsigned cp = 0;
					int k, ok = 1;
					for (k = 0; k < 4; k++) {
						char h = p[1 + k];
						int v;
						if (h >= '0' && h <= '9') v = h - '0';
						else if (h >= 'a' && h <= 'f') v = h - 'a' + 10;
						else if (h >= 'A' && h <= 'F') v = h - 'A' + 10;
						else { ok = 0; break; }
						cp = (cp << 4) | (unsigned)v;
					}
					if (ok) {
						p += 4; /* loop p++ moves past the last hex digit */
						if (cp >= 0xD800 && cp <= 0xDBFF && p[1] == '\\' && p[2] == 'u') {
							unsigned lo = 0;
							int k2, ok2 = 1;
							for (k2 = 0; k2 < 4; k2++) {
								char h = p[3 + k2];
								int v;
								if (h >= '0' && h <= '9') v = h - '0';
								else if (h >= 'a' && h <= 'f') v = h - 'a' + 10;
								else if (h >= 'A' && h <= 'F') v = h - 'A' + 10;
								else { ok2 = 0; break; }
								lo = (lo << 4) | (unsigned)v;
							}
							if (ok2 && lo >= 0xDC00 && lo <= 0xDFFF) {
								cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
								p += 6; /* skip the low surrogate escape */
							}
						}
						if (cp < 0x80) {
							if (i < bufsize - 1) buf[i++] = (char)cp;
						} else if (cp < 0x800) {
							if (i < bufsize - 2) {
								buf[i++] = (char)(0xC0 | (cp >> 6));
								buf[i++] = (char)(0x80 | (cp & 0x3F));
							}
						} else if (cp < 0x10000) {
							if (i < bufsize - 3) {
								buf[i++] = (char)(0xE0 | (cp >> 12));
								buf[i++] = (char)(0x80 | ((cp >> 6) & 0x3F));
								buf[i++] = (char)(0x80 | (cp & 0x3F));
							}
						} else {
							if (i < bufsize - 4) {
								buf[i++] = (char)(0xF0 | (cp >> 18));
								buf[i++] = (char)(0x80 | ((cp >> 12) & 0x3F));
								buf[i++] = (char)(0x80 | ((cp >> 6) & 0x3F));
								buf[i++] = (char)(0x80 | (cp & 0x3F));
							}
						}
					} else {
						buf[i++] = 'u';
					}
					break;
				}
				default: buf[i++] = *p; break;
			}
		} else {
			buf[i++] = *p;
		}
		p++;
	}
	buf[i] = 0;
	return i;
}

/* Extract integer value for a JSON key */
static int json_get_int(const char* json, const char* key, int default_val)
{
	char search[128];
	vlmcsd_snprintf(search, sizeof(search), "\"%s\"", key);
	const char* p = strstr(json, search);
	if (!p) return default_val;
	p += strlen(search);
	while (*p && (*p == ':' || *p == ' ' || *p == '\t')) p++;
	if (*p < '0' || *p > '9') return default_val;
	return atoi(p);
}

static void sync_config()
{
	char resp[65536];
	if (http_do("GET", "config.php", NULL, resp, sizeof(resp)) != 0) {
		ckms_log_generic("WARNING: Remote config sync failed; will retry later");
		g_last_sync = time(NULL);
		return;
	}

	char wl[65536] = "", bl[65536] = "";
	int wl_len = json_get_string(resp, "whitelist", wl, sizeof(wl));
	int bl_len = json_get_string(resp, "blacklist", bl, sizeof(bl));

	/* Apply the lists whenever the key is present in the response. An empty
	 * list from the web panel must clear the local list as well. */
	if (strstr(resp, "\"whitelist\"")) {
		ckms_acl_set_remote_whitelist(wl);
		FILE* f = fopen("whitelist.txt", "w");
		if (f) { fwrite(wl, 1, wl_len, f); fclose(f); }
	}
	if (strstr(resp, "\"blacklist\"")) {
		ckms_acl_set_remote_blacklist(bl);
		FILE* f = fopen("blacklist.txt", "w");
		if (f) { fwrite(bl, 1, bl_len, f); fclose(f); }
	}

	int rl = json_get_int(resp, "max_requests", -1);
	int rw = json_get_int(resp, "window_minutes", -1);
	if (rl > 0) g_ckms_config.max_requests = rl;
	if (rw > 0) g_ckms_config.window_minutes = rw;

	int lr = json_get_int(resp, "log_retention_days", -1);
	if (lr >= 0) g_ckms_config.log_retention_days = lr;

	int ge = json_get_int(resp, "geo_filter_enabled", -1);
	if (ge >= 0) g_ckms_config.geo_filter_enabled = ge;
	{
		char gc[256] = {0};
		if (json_get_string(resp, "geo_allow_countries", gc, sizeof(gc)) > 0) {
			vlmcsd_snprintf(g_ckms_config.geo_allow_countries, sizeof(g_ckms_config.geo_allow_countries), "%s", gc);
		}
	}

	ckms_log_generic("Remote config synced: wl=%d bl=%d max=%d/%dm log=%dd geo=%d", wl_len, bl_len,
		g_ckms_config.max_requests, g_ckms_config.window_minutes,
		g_ckms_config.log_retention_days, (int)g_ckms_config.geo_filter_enabled);
	g_last_sync = time(NULL);
}

static void remote_loop()
{
	g_remote_running = 1;
	while (g_remote_running) {
		time_t now = time(NULL);

		if (now - g_last_sync >= 600) sync_config();
		if (now - g_last_heartbeat >= 120) {
			send_heartbeat();
			g_last_heartbeat = now;
		}

#ifdef _WIN32
		Sleep(10000);
#else
		sleep(10);
#endif
	}
}

#ifdef USE_THREADS
#ifndef _WIN32
static void* thread_main(void* arg) { (void)arg; remote_loop(); return NULL; }
#else
static DWORD WINAPI thread_main(LPVOID arg) { (void)arg; remote_loop(); return 0; }
#endif
#endif

void ckms_remote_init()
{
	g_last_heartbeat = 0;
	g_last_sync = 0;
	g_remote_running = 0;
}

void ckms_remote_start()
{
	const char* url = ckms_config_get_remote_url();
	int enabled = ckms_config_get_remote_enabled() ? 1 : 0;
#ifdef CKMS_HAVE_SSL
	const char* tls = "built-in";
#else
	const char* tls = "none(HAVE_SSL=0)";
#endif

	ckms_log_generic("CKMS %s startup: config_loaded=%d remote_enabled=%d url=%s tls=%s",
		CKMS_VERSION, ckms_config_file_loaded(), enabled,
		(url && *url) ? url : "(empty)", tls);

	if (!enabled) {
		ckms_log_generic("Remote management DISABLED: set RemoteEnable=true in config.ini and restart the service");
		return;
	}
#ifdef USE_THREADS
	ckms_log_generic("Remote management thread starting: heartbeat every 120s, config sync every 600s");
#ifndef _WIN32
	{
		int rc = pthread_create(&g_thread, NULL, thread_main, NULL);
		if (rc != 0)
			ckms_log_generic("ERROR: Remote management thread failed to start (pthread_create rc=%d)", rc);
		else
			pthread_detach(g_thread);
	}
#else
	g_thread = CreateThread(NULL, 0, thread_main, NULL, 0, NULL);
	if (!g_thread)
		ckms_log_generic("ERROR: Remote management thread failed to start (CreateThread error %lu)", (unsigned long)GetLastError());
	else
		CloseHandle(g_thread);
#endif
#else
	g_remote_running = 1;
	ckms_log_generic("WARNING: built without THREADS=1; remote management only reports on incoming KMS connections. Rebuild with THREADS=1 (default) for reliable heartbeats and config sync.");
#endif
}

void ckms_remote_stop() { g_remote_running = 0; }

void ckms_remote_heartbeat()
{
	if (!ckms_config_get_remote_enabled()) return;
#ifndef USE_THREADS
	time_t now = time(NULL);
	if (now - g_last_heartbeat >= 120) { send_heartbeat(); g_last_heartbeat = now; }
	if (now - g_last_sync >= 600) sync_config();
#endif
}

void ckms_remote_sync_config()
{
	if (!ckms_config_get_remote_enabled()) return;
	sync_config();
}

void ckms_remote_cleanup()
{
	ckms_remote_stop();
#ifdef CKMS_HAVE_SSL
	if (g_ssl_ctx) {
		SSL_CTX_free(g_ssl_ctx);
		g_ssl_ctx = NULL;
	}
#endif
}
