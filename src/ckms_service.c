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

#ifndef _WIN32
#include <unistd.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <errno.h>
#ifdef __APPLE__
#include <mach-o/dyld.h>
#endif
#else
#include <windows.h>
#include <shlwapi.h>
#endif

#include "ckms_service.h"
#include "helpers.h"

#ifdef _WIN32

static void windows_stop_existing_service(SC_HANDLE scm)
{
	SERVICE_STATUS status;
	SC_HANDLE svc = OpenServiceA(scm, CKMS_SERVICE_NAME, SERVICE_STOP | SERVICE_QUERY_STATUS);
	int i;
	if (!svc) return;
	if (QueryServiceStatus(svc, &status) && status.dwCurrentState != SERVICE_STOPPED) {
		ControlService(svc, SERVICE_CONTROL_STOP, &status);
		for (i = 0; i < 50; i++) {
			Sleep(200);
			if (!QueryServiceStatus(svc, &status) || status.dwCurrentState == SERVICE_STOPPED) break;
		}
	}
	CloseServiceHandle(svc);
}

static int windows_install_service()
{
	char exe_path[MAX_PATH];
	char bin_path[MAX_PATH];
	char svc_cmd[MAX_PATH + 64];
	SC_HANDLE scm, service;

	scm = OpenSCManagerA(NULL, NULL, SC_MANAGER_ALL_ACCESS);
	if (!scm) {
		DWORD err = GetLastError();
		printf("Failed to open SCM (Error: %lu)\n", err);
		return (int)err;
	}

	/* Stop an existing service first: Windows locks a running executable, and
	 * StartService on an already running service is a no-op (old binary keeps
	 * running after an upgrade). */
	windows_stop_existing_service(scm);

	GetModuleFileNameA(NULL, exe_path, sizeof(exe_path));

	CreateDirectoryA("C:\\ckmsd", NULL);

	vlmcsd_snprintf(bin_path, sizeof(bin_path), "C:\\ckmsd\\ckmsd.exe");
	vlmcsd_snprintf(svc_cmd, sizeof(svc_cmd), "C:\\ckmsd\\ckmsd.exe -i C:\\ckmsd\\config.ini");

	if (!CopyFileA(exe_path, bin_path, FALSE)) {
		DWORD err = GetLastError();
		if (err != ERROR_FILE_EXISTS && err != ERROR_ALREADY_EXISTS) {
			printf("Failed to copy binary to %s (Error: %lu)\n", bin_path, err);
			return (int)err;
		}
	}

	/* Copy config.ini from exe directory (never overwrite an existing one:
	 * upgrades must keep the user's RemoteUrl / API key settings) */
	{
		char exe_dir[MAX_PATH], cfg_src[MAX_PATH + 32], cfg_dst[MAX_PATH + 32];
		strncpy(exe_dir, exe_path, MAX_PATH);
		char* last_bs = strrchr(exe_dir, '\\');
		if (last_bs) {
			*last_bs = 0;
			snprintf(cfg_src, sizeof(cfg_src), "%s\\config.ini", exe_dir);
		} else {
			snprintf(cfg_src, sizeof(cfg_src), "config.ini");
		}
		snprintf(cfg_dst, sizeof(cfg_dst), "C:\\ckmsd\\config.ini");

		FILE* dst_f = fopen(cfg_dst, "r");
		if (dst_f) {
			fclose(dst_f);
			printf("Keeping existing %s\n", cfg_dst);
		} else {
			FILE* test_f = fopen(cfg_src, "r");
			if (test_f) {
				fclose(test_f);
				CopyFileA(cfg_src, cfg_dst, FALSE);
				printf("Copied %s -> %s\n", cfg_src, cfg_dst);
			} else {
				/* Create default config.ini */
				FILE* def_f = fopen(cfg_dst, "w");
				if (def_f) {
					fprintf(def_f, "; CKMS KMS Server Configuration\n");
					fprintf(def_f, "MaxRequests=20\n");
					fprintf(def_f, "WindowMinutes=1\n");
					fprintf(def_f, "RemoteEnable=false\n");
					fprintf(def_f, "RemoteUrl=\n");
					fprintf(def_f, "RemoteApiKey=\n");
					fprintf(def_f, "RemoteIPEnable=false\n");
					fprintf(def_f, "GeoFilterEnable=false\n");
					fprintf(def_f, "GeoAllowCountries=\n");
					fprintf(def_f, "GeoIPDatabase=\n");
					fprintf(def_f, "LogEnabled=true\n");
					fprintf(def_f, "LogRetentionDays=30\n");
					fprintf(def_f, "LogDir=C:\\ckmsd\\Log\n");
					fclose(def_f);
					printf("Created default %s\n", cfg_dst);
				}
			}
		}
	}

	/* Copy bundled GeoIP database if present next to the binary */
	{
		char exe_dir[MAX_PATH], db_src[MAX_PATH + 32];
		strncpy(exe_dir, exe_path, MAX_PATH);
		exe_dir[MAX_PATH - 1] = 0;
		{
			char* last_bs = strrchr(exe_dir, '\\');
			if (last_bs) {
				*last_bs = 0;
				snprintf(db_src, sizeof(db_src), "%s\\Merged-IP.mmdb", exe_dir);
				FILE* df = fopen(db_src, "rb");
				if (df) {
					fclose(df);
					if (CopyFileA(db_src, "C:\\ckmsd\\Merged-IP.mmdb", FALSE))
						printf("Copied GeoIP database to C:\\ckmsd\\Merged-IP.mmdb\n");
				}
			}
		}
	}

	/* Create Log directory */
	CreateDirectoryA("C:\\ckmsd\\Log", NULL);
	printf("Created C:\\ckmsd\\Log\\\n");

	service = CreateServiceA(
		scm,
		CKMS_SERVICE_NAME,
		"CKMS KMS Server",
		SERVICE_ALL_ACCESS,
		SERVICE_WIN32_OWN_PROCESS,
		SERVICE_AUTO_START,
		SERVICE_ERROR_NORMAL,
		svc_cmd,
		NULL, NULL, NULL, NULL, NULL);

	if (!service) {
		DWORD err = GetLastError();
		if (err == ERROR_SERVICE_EXISTS) {
			printf("Service already exists, updating...\n");
			service = OpenServiceA(scm, CKMS_SERVICE_NAME, SERVICE_ALL_ACCESS);
			if (service) {
				ChangeServiceConfigA(service,
					SERVICE_NO_CHANGE, SERVICE_AUTO_START,
					SERVICE_ERROR_NORMAL, svc_cmd,
					NULL, NULL, NULL, NULL, NULL, NULL);
			}
		} else {
			printf("Failed to create service (Error: %lu)\n", err);
			CloseServiceHandle(scm);
			return (int)err;
		}
	}

	if (service) {
		StartServiceA(service, 0, NULL);
		CloseServiceHandle(service);
	}

	/* Open firewall port 1688 */
	system("netsh advfirewall firewall add rule name=\"CKMS KMS\" dir=in action=allow protocol=TCP localport=1688");

	CloseServiceHandle(scm);
	printf("Service '%s' installed successfully on Windows.\n", CKMS_SERVICE_NAME);
	return 0;
}

static int windows_uninstall_service()
{
	SC_HANDLE scm, service;
	SERVICE_STATUS status;

	scm = OpenSCManagerA(NULL, NULL, SC_MANAGER_ALL_ACCESS);
	if (!scm) {
		printf("Failed to open SCM\n");
		return -1;
	}

	service = OpenServiceA(scm, CKMS_SERVICE_NAME, SERVICE_ALL_ACCESS);
	if (!service) {
		printf("Service '%s' not found.\n", CKMS_SERVICE_NAME);
		CloseServiceHandle(scm);
		return 0;
	}

	ControlService(service, SERVICE_CONTROL_STOP, &status);
	Sleep(1000);

	DeleteService(service);
	CloseServiceHandle(service);
	CloseServiceHandle(scm);

	/* Remove firewall rule */
	system("netsh advfirewall firewall delete rule name=\"CKMS KMS\"");

	/* Remove directory */
	system("rmdir /s /q C:\\ckmsd");

	printf("Service '%s' uninstalled successfully.\n", CKMS_SERVICE_NAME);
	return 0;
}

#else /* Linux/Unix */

static int detect_init_system()
{
	FILE* f = fopen("/proc/1/comm", "r");
	if (f) {
		char buf[64] = {0};
		fgets(buf, sizeof(buf), f);
		fclose(f);
		if (strstr(buf, "systemd")) return 1;
	}

	if (system("which systemctl > /dev/null 2>&1") == 0) return 1;

	return 0;
}

static int linux_install_service()
{
	char exe_path[PATH_MAX];
	char cmd[2048];

#ifdef __APPLE__
	uint32_t size = sizeof(exe_path);
	_NSGetExecutablePath(exe_path, &size);
#else
	ssize_t len = readlink("/proc/self/exe", exe_path, sizeof(exe_path) - 1);
	if (len < 0) {
		printf("Cannot determine executable path\n");
		return -1;
	}
	exe_path[len] = 0;
#endif

	printf("Copying binary to /opt/ckmsd/...\n");

	mkdir("/opt/ckmsd", 0755);

	snprintf(cmd, sizeof(cmd), "cp -f \"%s\" /opt/ckmsd/ckmsd", exe_path);
	system(cmd);
	chmod("/opt/ckmsd/ckmsd", 0755);

	/* Copy config.ini if it exists near the binary */
	{
		char exe_dir[PATH_MAX], config_src[PATH_MAX + 32], config_dst[PATH_MAX + 32];
		snprintf(exe_dir, sizeof(exe_dir), "%s", exe_path);
		char* last_slash = strrchr(exe_dir, '/');
		if (last_slash) {
			*last_slash = 0;
			snprintf(config_src, sizeof(config_src), "%s/config.ini", exe_dir);
			snprintf(config_dst, sizeof(config_dst), "/opt/ckmsd/config.ini");
		} else {
			snprintf(config_src, sizeof(config_src), "config.ini");
			snprintf(config_dst, sizeof(config_dst), "/opt/ckmsd/config.ini");
		}

		/* Never overwrite an existing config.ini: upgrades must keep the
		 * user's RemoteEnable / RemoteUrl / RemoteApiKey settings. */
		FILE* dst_f = fopen(config_dst, "r");
		if (dst_f) {
			fclose(dst_f);
			printf("Keeping existing %s\n", config_dst);
		} else {
			FILE* test_f = fopen(config_src, "r");
			if (test_f) {
				fclose(test_f);
				snprintf(cmd, sizeof(cmd), "cp -f \"%s\" \"%s\"", config_src, config_dst);
				system(cmd);
				printf("Copied %s to %s\n", config_src, config_dst);
			} else {
				/* Create a default config.ini */
				FILE* def_f = fopen(config_dst, "w");
				if (def_f) {
					fprintf(def_f, "; CKMS KMS Server Configuration\n");
					fprintf(def_f, "MaxRequests=20\n");
					fprintf(def_f, "WindowMinutes=1\n");
					fprintf(def_f, "RemoteEnable=false\n");
					fprintf(def_f, "RemoteUrl=\n");
					fprintf(def_f, "RemoteApiKey=\n");
					fprintf(def_f, "RemoteIPEnable=false\n");
					fprintf(def_f, "GeoFilterEnable=false\n");
					fprintf(def_f, "GeoAllowCountries=\n");
					fprintf(def_f, "GeoIPDatabase=\n");
					fprintf(def_f, "LogEnabled=true\n");
					fprintf(def_f, "LogRetentionDays=30\n");
					fprintf(def_f, "LogDir=/opt/ckmsd/Log\n");
					fclose(def_f);
					printf("Created default %s\n", config_dst);
				}
			}
		}
	}

	/* Copy bundled GeoIP database if it exists next to the binary */
	{
		char exe_dir[PATH_MAX], db_src[PATH_MAX + 32];
		snprintf(exe_dir, sizeof(exe_dir), "%s", exe_path);
		{
			char* last_slash = strrchr(exe_dir, '/');
			if (last_slash) {
				*last_slash = 0;
				snprintf(db_src, sizeof(db_src), "%s/Merged-IP.mmdb", exe_dir);
				if (access(db_src, R_OK) == 0) {
					snprintf(cmd, sizeof(cmd), "cp -f \"%s\" /opt/ckmsd/Merged-IP.mmdb", db_src);
					system(cmd);
					chmod("/opt/ckmsd/Merged-IP.mmdb", 0644);
					printf("Copied GeoIP database to /opt/ckmsd/Merged-IP.mmdb\n");
				}
			}
		}
	}

	/* Create Log directory */
	mkdir("/opt/ckmsd/Log", 0755);
	printf("Created /opt/ckmsd/Log/\n");

	int use_systemd = detect_init_system();

	if (use_systemd) {
		printf("Detected systemd. Creating systemd service...\n");

		system("mkdir -p /etc/systemd/system/");
		FILE* f = fopen("/etc/systemd/system/ckms.service", "w");
		if (!f) {
			printf("Cannot write to /etc/systemd/system/ckms.service. Try running as root.\n");
			return -1;
		}

		fprintf(f, "[Unit]\n");
		fprintf(f, "Description=CKMS KMS Server\n");
		fprintf(f, "After=network.target\n\n");
		fprintf(f, "[Service]\n");
		fprintf(f, "Type=simple\n");
		fprintf(f, "WorkingDirectory=/opt/ckmsd\n");
		fprintf(f, "ExecStart=/opt/ckmsd/ckmsd -D -e -i /opt/ckmsd/config.ini\n");
		fprintf(f, "Restart=always\n");
		fprintf(f, "RestartSec=5\n\n");
		fprintf(f, "[Install]\n");
		fprintf(f, "WantedBy=multi-user.target\n");
		fclose(f);

		system("systemctl daemon-reload");
		system("systemctl enable ckms");
		/* Restart (not start): start is a no-op on an already running unit,
		 * so the old binary would keep running after an upgrade. */
		system("systemctl restart ckms");
	} else {
		printf("Using init.d script...\n");

		FILE* f = fopen("/etc/init.d/ckms", "w");
		if (!f) {
			printf("Cannot write to /etc/init.d/ckms. Try running as root.\n");
			return -1;
		}

		fprintf(f, "#!/bin/sh\n");
		fprintf(f, "### BEGIN INIT INFO\n");
		fprintf(f, "# Provides:          ckms\n");
		fprintf(f, "# Required-Start:    $network $remote_fs\n");
		fprintf(f, "# Required-Stop:     $network $remote_fs\n");
		fprintf(f, "# Default-Start:     2 3 4 5\n");
		fprintf(f, "# Default-Stop:      0 1 6\n");
		fprintf(f, "# Short-Description: CKMS KMS Server\n");
		fprintf(f, "### END INIT INFO\n\n");
		fprintf(f, "cd /opt/ckmsd\n");
		fprintf(f, "PIDFILE=/var/run/ckmsd.pid\n");
		fprintf(f, "case \"$1\" in\n");
		fprintf(f, "  start)\n");
		fprintf(f, "    cd /opt/ckmsd && /opt/ckmsd/ckmsd -D -e -i /opt/ckmsd/config.ini -p $PIDFILE &\n");
		fprintf(f, "    ;;\n");
		fprintf(f, "  stop)\n");
		fprintf(f, "    pid=$(cat $PIDFILE 2>/dev/null)\n");
		fprintf(f, "    if [ -n \"$pid\" ]; then kill \"$pid\" 2>/dev/null; rm -f $PIDFILE; else pkill -x -o ckmsd 2>/dev/null; fi\n");
		fprintf(f, "    ;;\n");
		fprintf(f, "  restart)\n");
		fprintf(f, "    pid=$(cat $PIDFILE 2>/dev/null)\n");
		fprintf(f, "    if [ -n \"$pid\" ]; then kill \"$pid\" 2>/dev/null; rm -f $PIDFILE; else pkill -x -o ckmsd 2>/dev/null; fi\n");
		fprintf(f, "    sleep 1\n");
		fprintf(f, "    cd /opt/ckmsd && /opt/ckmsd/ckmsd -D -e -i /opt/ckmsd/config.ini -p $PIDFILE &\n");
		fprintf(f, "    ;;\n");
		fprintf(f, "esac\n");
		fprintf(f, "exit 0\n");
		fclose(f);

		chmod("/etc/init.d/ckms", 0755);

		if (system("which update-rc.d > /dev/null 2>&1") == 0) {
			system("update-rc.d ckms defaults");
		} else if (system("which chkconfig > /dev/null 2>&1") == 0) {
			system("chkconfig ckms on");
		}

		/* Stop any previous instance first so the upgraded binary actually runs */
		system("/etc/init.d/ckms stop 2>/dev/null");
		system("/etc/init.d/ckms start");
	}

	/* Open firewall port 1688 */
	printf("Opening firewall port 1688...\n");

	if (system("which firewall-cmd > /dev/null 2>&1") == 0) {
		system("firewall-cmd --permanent --add-port=1688/tcp 2>/dev/null");
		system("firewall-cmd --reload 2>/dev/null");
	} else if (system("which ufw > /dev/null 2>&1") == 0) {
		system("ufw allow 1688/tcp 2>/dev/null");
	} else if (system("which iptables > /dev/null 2>&1") == 0) {
		system("iptables -I INPUT -p tcp --dport 1688 -j ACCEPT 2>/dev/null");
		system("iptables-save > /etc/iptables/rules.v4 2>/dev/null || iptables-save > /etc/sysconfig/iptables 2>/dev/null");
	}

	printf("Service '%s' installed successfully on Linux.\n", CKMS_SERVICE_NAME);
	return 0;
}

static int linux_uninstall_service()
{
	int use_systemd = detect_init_system();

	if (use_systemd) {
		system("systemctl stop ckms 2>/dev/null");
		system("systemctl disable ckms 2>/dev/null");
		system("rm -f /etc/systemd/system/ckms.service");
		system("systemctl daemon-reload");
	} else {
		system("/etc/init.d/ckms stop 2>/dev/null");

		if (system("which update-rc.d > /dev/null 2>&1") == 0) {
			system("update-rc.d ckms remove 2>/dev/null");
		} else if (system("which chkconfig > /dev/null 2>&1") == 0) {
			system("chkconfig ckms off 2>/dev/null");
		}

		system("rm -f /etc/init.d/ckms");
	}

	/* Close firewall port 1688 */
	if (system("which firewall-cmd > /dev/null 2>&1") == 0) {
		system("firewall-cmd --permanent --remove-port=1688/tcp 2>/dev/null");
		system("firewall-cmd --reload 2>/dev/null");
	} else if (system("which ufw > /dev/null 2>&1") == 0) {
		system("ufw delete allow 1688/tcp 2>/dev/null");
	} else if (system("which iptables > /dev/null 2>&1") == 0) {
		system("iptables -D INPUT -p tcp --dport 1688 -j ACCEPT 2>/dev/null");
	}

	/* Remove binary and directory */
	system("rm -f /opt/ckmsd/ckmsd");
	system("rmdir /opt/ckmsd 2>/dev/null");

	printf("Service '%s' uninstalled successfully.\n", CKMS_SERVICE_NAME);
	return 0;
}

#endif /* _WIN32 */

int ckms_service_install()
{
#ifdef _WIN32
	return windows_install_service();
#else
	return linux_install_service();
#endif
}

int ckms_service_uninstall()
{
#ifdef _WIN32
	return windows_uninstall_service();
#else
	return linux_uninstall_service();
#endif
}
