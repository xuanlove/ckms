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
#include <stdarg.h>
#include <time.h>

#include "ckms_log.h"
#include "ckms_config.h"
#include "helpers.h"
#include "shared_globals.h"

#ifndef _WIN32
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#else
#include <windows.h>
#endif

#ifdef USE_THREADS
#ifndef _WIN32
#include <pthread.h>
static pthread_mutex_t ckms_log_mutex = PTHREAD_MUTEX_INITIALIZER;
#else
#include <windows.h>
static CRITICAL_SECTION ckms_log_mutex;
static int ckms_log_mutex_init_done = 0;
#endif
#endif

static FILE* g_log_file = NULL;
static char g_log_filepath[1024];
static int g_log_day = -1;

static void log_lock()
{
#ifdef USE_THREADS
#ifndef _WIN32
	pthread_mutex_lock(&ckms_log_mutex);
#else
	if (!ckms_log_mutex_init_done) {
		InitializeCriticalSection(&ckms_log_mutex);
		ckms_log_mutex_init_done = 1;
	}
	EnterCriticalSection(&ckms_log_mutex);
#endif
#endif
}

static void log_unlock()
{
#ifdef USE_THREADS
#ifndef _WIN32
	pthread_mutex_unlock(&ckms_log_mutex);
#else
	LeaveCriticalSection(&ckms_log_mutex);
#endif
#endif
}

static void get_time_str(char* buf, int bufsize)
{
	time_t now = time(NULL);
#ifdef _WIN32
	struct tm tm_buf;
	localtime_s(&tm_buf, &now);
	strftime(buf, bufsize, "%Y-%m-%d %H:%M:%S", &tm_buf);
#elif defined(_POSIX_REENTRANT_FUNCTIONS) || defined(__linux__)
	struct tm tm_buf;
	localtime_r(&now, &tm_buf);
	strftime(buf, bufsize, "%Y-%m-%d %H:%M:%S", &tm_buf);
#else
	struct tm* tm_ptr = localtime(&now);
	if (tm_ptr) strftime(buf, bufsize, "%Y-%m-%d %H:%M:%S", tm_ptr);
	else vlmcsd_snprintf(buf, bufsize, "0000-00-00 00:00:00");
#endif
}

static void ensure_log_dir()
{
	const char* log_dir = g_ckms_config.log_dir;
	if (!log_dir || !*log_dir) log_dir = "Log";

#ifdef _WIN32
	CreateDirectoryA(log_dir, NULL);
#else
	mkdir(log_dir, 0755);
#endif
}

#ifndef _WIN32
#include <dirent.h>
#endif

static void log_cleanup_old()
{
	int retention = g_ckms_config.log_retention_days;
	if (retention <= 0) return;

	const char* log_dir = g_ckms_config.log_dir;
	if (!log_dir || !*log_dir) log_dir = "Log";

	time_t now = time(NULL);
	time_t cutoff = now - (time_t)retention * 86400;

#ifdef _WIN32
	WIN32_FIND_DATAA fd;
	HANDLE hFind;
	char pattern[512];
	vlmcsd_snprintf(pattern, sizeof(pattern), "%s\\*.log", log_dir);
	hFind = FindFirstFileA(pattern, &fd);
	if (hFind == INVALID_HANDLE_VALUE) return;
	do {
		char fullpath[1024];
		vlmcsd_snprintf(fullpath, sizeof(fullpath), "%s\\%s", log_dir, fd.cFileName);
		HANDLE hFile = CreateFileA(fullpath, 0, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
		if (hFile != INVALID_HANDLE_VALUE) {
			FILETIME ft;
			if (GetFileTime(hFile, NULL, NULL, &ft)) {
				ULARGE_INTEGER uli;
				uli.LowPart = ft.dwLowDateTime;
				uli.HighPart = ft.dwHighDateTime;
				time_t fileTime = (time_t)((uli.QuadPart - 116444736000000000ULL) / 10000000ULL);
				if (fileTime < cutoff) DeleteFileA(fullpath);
			}
			CloseHandle(hFile);
		}
	} while (FindNextFileA(hFind, &fd));
	FindClose(hFind);
#else
	DIR* dir = opendir(log_dir);
	if (!dir) return;
	struct dirent* entry;
	struct stat st;
	while ((entry = readdir(dir)) != NULL) {
		size_t nlen;
		if (entry->d_name[0] == '.') continue;
		/* Only remove our own log files (*.log), never other data */
		nlen = strlen(entry->d_name);
		if (nlen < 5 || strcmp(entry->d_name + nlen - 4, ".log") != 0) continue;
		char fullpath[1024];
		vlmcsd_snprintf(fullpath, sizeof(fullpath), "%s/%s", log_dir, entry->d_name);
		if (stat(fullpath, &st) == 0 && S_ISREG(st.st_mode)) {
			if (st.st_mtime < cutoff) unlink(fullpath);
		}
	}
	closedir(dir);
#endif
}

static void open_log_file()
{
	time_t now = time(NULL);
	int today;
	{
#ifdef _WIN32
		struct tm tm_buf;
		localtime_s(&tm_buf, &now);
		today = (tm_buf.tm_year + 1900) * 1000 + tm_buf.tm_yday;
#elif defined(_POSIX_REENTRANT_FUNCTIONS) || defined(__linux__)
		struct tm tm_buf;
		localtime_r(&now, &tm_buf);
		today = (tm_buf.tm_year + 1900) * 1000 + tm_buf.tm_yday;
#else
		struct tm* tm_ptr = localtime(&now);
		today = tm_ptr ? (tm_ptr->tm_year + 1900) * 1000 + tm_ptr->tm_yday : -1;
#endif
	}

	if (g_log_file && today == g_log_day) return;

	if (g_log_file) {
		fclose(g_log_file);
		g_log_file = NULL;
	}

	const char* log_dir = g_ckms_config.log_dir;
	if (!log_dir || !*log_dir) log_dir = "Log";

	ensure_log_dir();

	{
		char sep_str[2] = { '/', 0 };
		size_t dlen = strlen(log_dir);
		if (dlen > 0 && log_dir[dlen - 1] != '/' && log_dir[dlen - 1] != '\\')
			sep_str[0]
#ifdef _WIN32
				= '\\'
#else
				= '/'
#endif
			;

#ifdef _WIN32
		struct tm tm_buf;
		localtime_s(&tm_buf, &now);
		vlmcsd_snprintf(g_log_filepath, sizeof(g_log_filepath),
			"%s%s%04d%02d%02d.log", log_dir, sep_str,
			tm_buf.tm_year + 1900, tm_buf.tm_mon + 1, tm_buf.tm_mday);
#elif defined(_POSIX_REENTRANT_FUNCTIONS) || defined(__linux__)
		struct tm tm_buf;
		localtime_r(&now, &tm_buf);
		vlmcsd_snprintf(g_log_filepath, sizeof(g_log_filepath),
			"%s%s%04d%02d%02d.log", log_dir, sep_str,
			tm_buf.tm_year + 1900, tm_buf.tm_mon + 1, tm_buf.tm_mday);
#else
		struct tm* tm_ptr = localtime(&now);
		vlmcsd_snprintf(g_log_filepath, sizeof(g_log_filepath),
			"%s%s%04d%02d%02d.log", log_dir, sep_str,
			tm_ptr ? tm_ptr->tm_year + 1900 : 0,
			tm_ptr ? tm_ptr->tm_mon + 1 : 0,
			tm_ptr ? tm_ptr->tm_mday : 0);
#endif
	}

	g_log_file = fopen(g_log_filepath, "a");
	g_log_day = today;

	/* Clean up old logs on date change */
	log_cleanup_old();
}

void ckms_log_init()
{
	g_log_file = NULL;
	g_log_day = -1;
}

void ckms_log_request(const char* ip, const char* request_info)
{
	int file_on = g_ckms_config.log_enabled ? 1 : 0;
	int console_on = logstdout ? 1 : 0;
	if (!file_on && !console_on) return;
	log_lock();
	{
		char timebuf[64];
		get_time_str(timebuf, sizeof(timebuf));
		if (file_on) {
			open_log_file();
			if (g_log_file) {
				fprintf(g_log_file, "[%s] REQUEST  %s: %s\n", timebuf, ip ? ip : "-", request_info ? request_info : "");
				fflush(g_log_file);
			}
		}
		if (console_on) {
			fprintf(stdout, "[%s] REQUEST  %s: %s\n", timebuf, ip ? ip : "-", request_info ? request_info : "");
			fflush(stdout);
		}
	}
	log_unlock();
}

void ckms_log_response(const char* ip, const char* response_info)
{
	int file_on = g_ckms_config.log_enabled ? 1 : 0;
	int console_on = logstdout ? 1 : 0;
	if (!file_on && !console_on) return;
	log_lock();
	{
		char timebuf[64];
		get_time_str(timebuf, sizeof(timebuf));
		if (file_on) {
			open_log_file();
			if (g_log_file) {
				fprintf(g_log_file, "[%s] RESPONSE %s: %s\n", timebuf, ip ? ip : "-", response_info ? response_info : "");
				fflush(g_log_file);
			}
		}
		if (console_on) {
			fprintf(stdout, "[%s] RESPONSE %s: %s\n", timebuf, ip ? ip : "-", response_info ? response_info : "");
			fflush(stdout);
		}
	}
	log_unlock();
}

void ckms_log_generic(const char* fmt, ...)
{
	int file_on = g_ckms_config.log_enabled ? 1 : 0;
	int console_on = logstdout ? 1 : 0;
	char msg[2048];
	va_list args;

	if (!file_on && !console_on) return;

	va_start(args, fmt);
	vlmcsd_vsnprintf(msg, sizeof(msg), fmt, args);
	va_end(args);
	msg[sizeof(msg) - 1] = 0;

	log_lock();
	{
		char timebuf[64];
		get_time_str(timebuf, sizeof(timebuf));
		if (file_on) {
			open_log_file();
			if (g_log_file) {
				fprintf(g_log_file, "[%s] INFO: %s\n", timebuf, msg);
				fflush(g_log_file);
			}
		}
		if (console_on) {
			/* -e / logstdout: mirror CKMS messages to stdout as well so that
			 * foreground debugging shows remote/startup diagnostics directly. */
			fprintf(stdout, "[%s] INFO: %s\n", timebuf, msg);
			fflush(stdout);
		}
	}
	log_unlock();
}

void ckms_log_ban(const char* ip, const char* reason)
{
	int file_on = g_ckms_config.log_enabled ? 1 : 0;
	int console_on = logstdout ? 1 : 0;
	if (!file_on && !console_on) return;
	log_lock();
	{
		char timebuf[64];
		get_time_str(timebuf, sizeof(timebuf));
		if (file_on) {
			open_log_file();
			if (g_log_file) {
				fprintf(g_log_file, "[%s] BAN      %s: %s\n", timebuf, ip ? ip : "-", reason ? reason : "");
				fflush(g_log_file);
			}
		}
		if (console_on) {
			fprintf(stdout, "[%s] BAN      %s: %s\n", timebuf, ip ? ip : "-", reason ? reason : "");
			fflush(stdout);
		}
	}
	log_unlock();
}

void ckms_log_close()
{
	log_lock();
	if (g_log_file) {
		fclose(g_log_file);
		g_log_file = NULL;
	}
	log_unlock();
}
