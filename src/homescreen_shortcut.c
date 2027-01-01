/* Copyright (C) 2026 John Törnblom
 * Copyright (C) 2026 Garlic SaveMgr contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/uio.h>

#include <ps5/kernel.h>

#include "homescreen_shortcut.h"
#include "homescreen_assets.h"

#define TITLE_ID "GRLC10001"
#define IOVEC_SIZE(x) (sizeof(x) / sizeof(struct iovec))
#define IOVEC_ENTRY(x) {x ? x : 0, x ? strlen(x) + 1 : 0}

int sceAppInstUtilInitialize(void);
int sceAppInstUtilAppInstallAll(void *);
int sceAppInstUtilAppUnInstall(const char *);

static int remount_system_ex(void) {
    struct iovec iov[] = {
        IOVEC_ENTRY("from"),      IOVEC_ENTRY("/dev/ssd0.system_ex"),
        IOVEC_ENTRY("fspath"),    IOVEC_ENTRY("/system_ex"),
        IOVEC_ENTRY("fstype"),    IOVEC_ENTRY("exfatfs"),
        IOVEC_ENTRY("large"),     IOVEC_ENTRY("yes"),
        IOVEC_ENTRY("timezone"),  IOVEC_ENTRY("static"),
        IOVEC_ENTRY("async"),     IOVEC_ENTRY(NULL),
        IOVEC_ENTRY("ignoreacl"), IOVEC_ENTRY(NULL),
    };
    return nmount(iov, IOVEC_SIZE(iov), MNT_UPDATE);
}

static int install_file(const char *path, const uint8_t *data, size_t size) {
    FILE *file = fopen(path, "wb");
    if (!file) return -1;
    if (data && size && fwrite(data, size, 1, file) != 1) {
        fclose(file);
        return -1;
    }
    return fclose(file);
}

static int install_directory(const char *path) {
    if (mkdir(path, 0755) && errno != EEXIST) return -1;
    return 0;
}

static int install_app(const char *title_id, const char *directory) {
    int (*sceAppInstUtilAppInstallTitleDir)(const char *, const char *, void *) = NULL;
    uint32_t handle;
    if (!kernel_dynlib_handle(-1, "libSceAppInstUtil.sprx", &handle))
        sceAppInstUtilAppInstallTitleDir = (void *)kernel_dynlib_resolve(-1, handle, "Wudg3Xe3heE");
    if (sceAppInstUtilAppInstallTitleDir)
        return sceAppInstUtilAppInstallTitleDir(title_id, directory, NULL);
    return sceAppInstUtilAppInstallAll(NULL);
}

static int fail(char *error, size_t error_size, const char *stage, int code) {
    snprintf(error, error_size, "%s failed (0x%x, errno=%d)", stage, code, errno);
    return code ? code : -1;
}

int homescreen_shortcut_install(int fullscreen, char *error, size_t error_size) {
    const uint8_t *param = fullscreen ? homescreen_param_fullscreen_json : homescreen_param_json;
    const size_t param_size = fullscreen ? homescreen_param_fullscreen_json_len : homescreen_param_json_len;
    int result = sceAppInstUtilInitialize();
    if (result) return fail(error, error_size, "App installer initialization", result);

    sceAppInstUtilAppUnInstall(TITLE_ID);
    result = remount_system_ex();
    if (result) return fail(error, error_size, "System app filesystem remount", result);

    if (install_directory("/system_ex/app/" TITLE_ID) ||
        install_directory("/system_ex/app/" TITLE_ID "/sce_sys"))
        return fail(error, error_size, "System app directory creation", errno);
    if (install_file("/system_ex/app/" TITLE_ID "/eboot.bin", NULL, 0) ||
        install_file("/system_ex/app/" TITLE_ID "/sce_sys/param.json", param, param_size))
        return fail(error, error_size, "System app metadata write", errno);

    if (install_directory("/user/app/" TITLE_ID) ||
        install_directory("/user/app/" TITLE_ID "/sce_sys"))
        return fail(error, error_size, "User app directory creation", errno);
    if (install_file("/user/app/" TITLE_ID "/sce_sys/icon0.png",
                     homescreen_icon0_png, homescreen_icon0_png_len) ||
        install_file("/user/app/" TITLE_ID "/sce_sys/pic0.png",
                     homescreen_pic0_png, homescreen_pic0_png_len) ||
        install_file("/user/app/" TITLE_ID "/sce_sys/pic1.png",
                     homescreen_pic1_png, homescreen_pic1_png_len) ||
        install_file("/user/app/" TITLE_ID "/sce_sys/param.json", param, param_size))
        return fail(error, error_size, "User app asset write", errno);

    result = install_app(TITLE_ID, "/user/app/");
    if (result) return fail(error, error_size, "Homescreen app registration", result);
    snprintf(error, error_size, "Installed");
    return 0;
}
