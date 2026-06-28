#ifndef CKMS_REMOTE_H
#define CKMS_REMOTE_H

#ifndef CONFIG
#define CONFIG "config.h"
#endif
#include CONFIG

#include "types.h"

void ckms_remote_init();
void ckms_remote_start();
void ckms_remote_stop();
void ckms_remote_heartbeat();
void ckms_remote_sync_config();
void ckms_remote_cleanup();

#endif
