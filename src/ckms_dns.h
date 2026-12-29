#ifndef CKMS_DNS_H
#define CKMS_DNS_H

#ifndef CONFIG
#define CONFIG "config.h"
#endif
#include CONFIG

#include "types.h"

/* Resolve a hostname to an IPv4 address (network byte order) WITHOUT using
 * getaddrinfo()/NSS on POSIX. On glibc statically linked binaries,
 * getaddrinfo() may dlopen system NSS modules (libnss_resolve.so.2,
 * libnss_myhostname.so.2, ...) which pulls a second, shared libc into the
 * process and causes crashes. This resolver only uses numeric literals,
 * /etc/hosts and raw DNS queries against /etc/resolv.conf nameservers.
 *
 * Returns 1 on success (out_addr filled), 0 on failure. */
int ckms_resolve_ipv4(const char* host, uint32_t* out_addr);

#endif
