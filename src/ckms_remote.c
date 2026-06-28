#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif

#ifndef CONFIG
#define CONFIG "config.h"
#endif
#include CONFIG

/* CKMS_HAVE_SSL is controlled by the build system (make HAVE_SSL=1).
 * When undefined, remote management uses plain HTTP only. */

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

	if (getaddrinfo(host, port_str, &hints, &res) != 0 || !res) {
		ckms_closesock(sock);
		return CKMS_INVALID_SOCK;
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

static int http_do(const char* method, const char* url_path, const char* body, char* resp, int resp_size)
{
	const char* api_url = ckms_config_get_remote_url();
	if (!api_url || !*api_url) return -1;

	char host[256], path[1024];
	int port = 80, use_tls = 0;

	const char* p = api_url;
	if (strncmp(p, "https://", 8) == 0) { p += 8; port = 443; use_tls = 1; }
	else if (strncmp(p, "http://", 7) == 0) p += 7;

	const char* slash = strchr(p, '/');
	if (slash) {
		int hl = (int)(slash - p);
		if (hl > 255) hl = 255;
		memcpy(host, p, hl); host[hl] = 0;
		/* Combine base path with url_path, avoiding double slashes */
		if (url_path && url_path[0] == '/') {
			/* url_path is absolute: use it as-is */
			vlmcsd_snprintf(path, sizeof(path), "%s", url_path);
		} else {
			/* Remove trailing / from base path if present */
			int slen = (int)strlen(slash);
			while (slen > 0 && slash[slen-1] == '/') slen--;
			vlmcsd_snprintf(path, sizeof(path), "%.*s/%s", slen, slash, url_path ? url_path : "");
		}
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
			SSL_free(ssl);
			conn_close(&conn);
			return -1;
		}
		conn.ssl = ssl;
	}
#endif

	const char* api_key = ckms_config_get_remote_api_key();
#define HTTP_BUF_SIZE 32768
	char* request = (char*)vlmcsd_malloc(HTTP_BUF_SIZE);
	if (!request) { conn_close(&conn); return -1; }
	int req_len;

	if (body) {
		req_len = vlmcsd_snprintf(request, HTTP_BUF_SIZE,
			"%s %s HTTP/1.0\r\n"
			"Host: %s\r\n"
			"X-Api-Key: %s\r\n"
			"Content-Type: application/json\r\n"
			"Content-Length: %d\r\n"
			"Connection: close\r\n"
			"\r\n"
			"%s",
			method, path, host, api_key, (int)strlen(body), body);
	} else {
		req_len = vlmcsd_snprintf(request, HTTP_BUF_SIZE,
			"%s %s HTTP/1.0\r\n"
			"Host: %s\r\n"
			"X-Api-Key: %s\r\n"
			"Connection: close\r\n"
			"\r\n",
			method, path, host, api_key);
	}

	if (conn_send(&conn, request, req_len) != req_len) {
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
	if (body_start && resp && resp_size > 0) {
		body_start += 4;
		int copy = (int)strlen(body_start);
		if (copy >= resp_size) copy = resp_size - 1;
		memcpy(resp, body_start, copy);
		resp[copy] = 0;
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

	/* Check for chunked transfer encoding */
	char* te = buf;
	int is_chunked = 0;
	while (te < body) {
		char* hdr_end = strstr(te, "\r\n");
		if (!hdr_end) break;
		if (hdr_end - te > 30 && !strncasecmp(te, "transfer-encoding:", 18)) {
			if (strstr(te, "chunked")) is_chunked = 1;
		}
		te = hdr_end + 2;
	}

	if (is_chunked) {
		char* p = body;
		char* dst = buf;
		char* dst_end = buf + bufsize - 1;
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
	} else {
		/* Trim trailing whitespace for plain body */
		char* end = body + strlen(body) - 1;
		while (end >= body && (*end == '\r' || *end == '\n' || *end == ' ' || *end == '\t')) end--;
		*(end + 1) = 0;
		memmove(buf, body, strlen(body) + 1);
	}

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
	const char* ccbl = ckms_acl_get_ccblacklist();
	char my_addr[256] = "127.0.0.2:1688";
	int have_remote_ip = 0;

	/* Try remote IP first if enabled */
	if (g_ckms_config.remote_ip_enabled) {
		char* rip = get_remote_ip();
		if (rip) {
			vlmcsd_snprintf(my_addr, sizeof(my_addr), "%s", rip);
			have_remote_ip = 1;
		}
		ckms_log_generic("RemoteIP: using %s", my_addr);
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

	char* ccbl_escaped = NULL;
	int cc_lines = 0;
	{
		const char* p = ccbl ? ccbl : "";
		while (*p && cc_lines < 500) {
			if (*p == '\n') cc_lines++;
			p++;
		}
	}
	int cc_total = ccbl ? (int)strlen(ccbl) + 1 : 1;
	ccbl_escaped = (char*)vlmcsd_malloc(cc_total * 4 + 1024);
	ccbl_escaped[0] = 0;

	if (ccbl && *ccbl) {
		char* buf = vlmcsd_strdup(ccbl);
		char* line = strtok(buf, "\n");
		int first = 1;
		strcat(ccbl_escaped, "[");
		while (line) {
			const char* s = line;
			while (*s && isspace((unsigned char)*s)) s++;
			if (*s) {
				char* comma = strchr(s, ',');
				if (comma) *comma = 0;
				if (!first) strcat(ccbl_escaped, ",");
				strcat(ccbl_escaped, "\"");
				char tmp[256];
				int j = 0;
				const char* t = s;
				while (*t && j < 250) {
					if (*t == '"' || *t == '\\') { tmp[j++] = '\\'; if (j < 250) tmp[j++] = *t; }
					else if (*t == '\r' || *t == '\n') break;
					else tmp[j++] = *t;
					t++;
				}
				tmp[j] = 0;
				strcat(ccbl_escaped, tmp);
				strcat(ccbl_escaped, "\"");
				first = 0;
			}
			line = strtok(NULL, "\n");
		}
		strcat(ccbl_escaped, "]");
		free(buf);
	} else {
		strcpy(ccbl_escaped, "[]");
	}

	char* body = (char*)vlmcsd_malloc(32768);
	if (!body) { free(ccbl_escaped); return; }
	vlmcsd_snprintf(body, 32768,
		"{\"version\":\"ckms-1.0\",\"listen_addr\":\"%s\",\"blocked_ips\":%s}",
		my_addr, ccbl_escaped);

	http_do("POST", "/api/heartbeat.php", body, NULL, 0);
	free(ccbl_escaped);
	free(body);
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
				case '\\': buf[i++] = '\\'; break;
				case '\"': buf[i++] = '\"'; break;
				case '/':  buf[i++] = '/'; break;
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
	if (http_do("GET", "/api/config.php", NULL, resp, sizeof(resp)) != 0) {
		g_last_sync = time(NULL);
		return;
	}

	char wl[65536], bl[65536];
	int wl_len = json_get_string(resp, "whitelist", wl, sizeof(wl));
	int bl_len = json_get_string(resp, "blacklist", bl, sizeof(bl));

	if (wl_len > 0) {
		ckms_acl_set_remote_whitelist(wl);
		FILE* f = fopen("whitelist.txt", "w");
		if (f) { fwrite(wl, 1, wl_len, f); fclose(f); }
	}
	if (bl_len > 0) {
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
		g_ckms_config.max_requests, g_ckms_config.window_minutes);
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
	if (!ckms_config_get_remote_enabled()) return;
#ifdef USE_THREADS
#ifndef _WIN32
	pthread_create(&g_thread, NULL, thread_main, NULL);
	pthread_detach(g_thread);
#else
	g_thread = CreateThread(NULL, 0, thread_main, NULL, 0, NULL);
	if (g_thread) CloseHandle(g_thread);
#endif
#else
	g_remote_running = 1;
	ckms_log_generic("Remote mode enabled (no threading)");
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
