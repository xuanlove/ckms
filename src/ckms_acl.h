#ifndef CKMS_ACL_H
#define CKMS_ACL_H

#ifndef CONFIG
#define CONFIG "config.h"
#endif
#include CONFIG

#include "types.h"

#define CKMS_ACL_ALLOW    0
#define CKMS_ACL_DENY     1
#define CKMS_ACL_AUTOBAN  2

void ckms_acl_init();
void ckms_acl_reload();
void ckms_acl_cleanup();

int ckms_acl_check(const char* ip);

void ckms_acl_add_autoban(const char* ip);
void ckms_acl_clear_autoban();
int ckms_acl_is_autobanned(const char* ip);

void ckms_acl_set_remote_whitelist(const char* data);
void ckms_acl_set_remote_blacklist(const char* data);

#define CKMS_MAX_AUTOBAN_ENTRIES 4096
/* Writes newline-separated auto-banned IP tokens into out, returns bytes written. */
int ckms_acl_get_ccblacklist(char* out, int out_size);

#endif
