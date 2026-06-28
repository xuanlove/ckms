#ifndef CKMS_LOG_H
#define CKMS_LOG_H

#ifndef CONFIG
#define CONFIG "config.h"
#endif
#include CONFIG

#include "types.h"

void ckms_log_init();
void ckms_log_request(const char* ip, const char* request_info);
void ckms_log_response(const char* ip, const char* response_info);
void ckms_log_generic(const char* fmt, ...);
void ckms_log_ban(const char* ip, const char* reason);
void ckms_log_close();

#endif
