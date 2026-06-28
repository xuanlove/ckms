#ifndef CKMS_SERVICE_H
#define CKMS_SERVICE_H

#ifndef CONFIG
#define CONFIG "config.h"
#endif
#include CONFIG

#include "types.h"

#define CKMS_SERVICE_NAME "ckms"

int ckms_service_install();
int ckms_service_uninstall();

#endif
