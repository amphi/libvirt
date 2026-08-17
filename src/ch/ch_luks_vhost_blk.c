#include <config.h>
#include <fcntl.h>
#include <unistd.h>

#include "ch_luks_vhost_blk.h"

#include "datatypes.h"
#include "driver.h"
#include "libvirt/libvirt.h"
#include "virfile.h"
#include "viridentity.h"
#include "virlog.h"
#include "virpidfile.h"
#include "virsecret.h"
#include "virsecureerase.h"
#include "virutil.h"
#include "viruuid.h"

#define VIR_FROM_THIS VIR_FROM_CH

VIR_LOG_INIT("ch.ch_luks_vhost_blk");

bool
virCHDiskUsesLuksVhostBlk(const virDomainDiskDef *disk)
{
    return STREQ_NULLABLE(virDomainDiskGetDriver(disk),
                          CH_LUKS_VHOST_BLK_DRIVER);
}

static char *
virCHLuksVhostBlkBaseName(const virDomainDef *def,
                          const virDomainDiskDef *disk)
{
    char uuid[VIR_UUID_STRING_BUFLEN];
    virUUIDFormat(def->uuid, uuid);
    return g_strdup_printf("%s-%s-luks-vhost-blk", uuid, disk->dst);
}

char *
virCHLuksVhostBlkSocketPath(const char *stateDir,
                            const virDomainDef *def,
                            const virDomainDiskDef *disk)
{
    g_autofree char *basename = NULL;
    basename = virCHLuksVhostBlkBaseName(def, disk);
    return g_strdup_printf("%s/%s.sock",
                           stateDir, basename);
}

virCHLuksVhostBlk *
virCHLuksVhostBlkNew(const char *stateDir,
                     const virDomainDef *def,
                     virDomainDiskDef *disk)
{
    g_autoptr(virCHLuksVhostBlk) proc = NULL;
    g_autofree char *basename = NULL;
    char uuid[VIR_UUID_STRING_BUFLEN];

    proc = g_new0(virCHLuksVhostBlk, 1);
    proc->disk = disk;
    proc->pid = -1;

    basename = virCHLuksVhostBlkBaseName(def, disk);

    proc->socketPath =
        virCHLuksVhostBlkSocketPath(stateDir, def, disk);

    proc->pidfile =
        virPidFileBuildPath(stateDir, basename);

    virUUIDFormat(def->uuid, uuid);
    proc->mappingName =
        g_strdup_printf("libvirt-%s-%s", uuid, disk->dst);

    if (!proc->socketPath ||
        !proc->pidfile ||
        !proc->mappingName)
            return NULL;

    return g_steal_pointer(&proc);
}

char *
virCHLuksVhostBlkCreateKeyFile(virCHLuksVhostBlk *proc,
                               const char *stateDir)
{
    virStorageEncryption *enc = proc->disk->src->encryption;
    g_autofree char *keyPath = NULL;
    g_autofree uint8_t *secret = NULL;
    g_autoptr(virConnect) conn = NULL;
    VIR_IDENTITY_AUTORESTORE virIdentity *oldident = NULL;
    VIR_AUTOCLOSE fd = -1;
    size_t secretlen = 0;

    if (!enc || enc->nsecrets != 1) {
        virReportError(VIR_ERR_INTERNAL_ERROR, "%s",
                       _("invalid encryption configuration for "
                         "luks-vhost-blk"));
        return NULL;
    }

    keyPath = g_strdup_printf("%s/%s.secret.XXXXXX",
                              stateDir,
                              proc->mappingName);

    if ((fd = g_mkstemp_full(keyPath,
                             O_RDWR | O_CLOEXEC,
                             S_IRUSR | S_IWUSR)) < 0) {
        virReportSystemError(errno, "%s",
                             _("failed to create temporary "
                               "luks-vhost-blk key file"));
        return NULL;
    }

    if (!(oldident = virIdentityElevateCurrent()))
        goto error;

    if (!(conn = virGetConnectSecret()))
        goto error;

    if (virSecretGetSecretString(
            conn,
            &enc->secrets[0]->seclookupdef,
            VIR_SECRET_USAGE_TYPE_VOLUME,
            &secret,
            &secretlen) < 0)
        goto error;

    if (safewrite(fd, secret, secretlen) < 0) {
        virReportSystemError(errno, "%s",
                             _("failed to write temporary "
                               "luks-vhost-blk key file"));
        goto error;
    }

    virSecureErase(secret, secretlen);

    if (VIR_CLOSE(fd) < 0) {
        virReportSystemError(errno, "%s",
                             _("failed to close temporary "
                               "luks-vhost-blk key file"));
        goto error;
    }

    return g_steal_pointer(&keyPath);

 error:
    if (secret)
        virSecureErase(secret, secretlen);

    VIR_FORCE_CLOSE(fd);

    if (keyPath && unlink(keyPath) < 0 && errno != ENOENT)
        VIR_WARN("Unable to remove temporary key file '%s': %s",
                 keyPath, g_strerror(errno));

    return NULL;
}

virCommand *
virCHLuksVhostBlkBuildCommand(virCHLuksVhostBlk *proc,
                              const char *keyPath,
                              bool migrationDestination)
{
    g_autoptr(virCommand) cmd = NULL;

    cmd = virCommandNew(CH_LUKS_VHOST_BLK_BINARY);

    virCommandAddArgList(cmd,
                         "--socket", proc->socketPath,
                         "--image", proc->disk->src->path,
                         "--image-format", "luks2",
                         "--mapping-name", proc->mappingName,
                         NULL);

    if (!proc->disk->src->readonly)
        virCommandAddArg(cmd, "--writable");

    if (migrationDestination) {
        virCommandAddArg(cmd, "--receive-key-from-migration");
    } else {
        if (!keyPath) {
            virReportError(VIR_ERR_INTERNAL_ERROR, "%s",
                           _("missing luks-vhost-blk key path"));
            return NULL;
        }

        virCommandAddArgList(cmd,
                             "--key-file", keyPath,
                             NULL);
    }

    virCommandSetPidFile(cmd, proc->pidfile);
    virCommandDaemonize(cmd);

    return g_steal_pointer(&cmd);
}

void
virCHLuksVhostBlkFree(virCHLuksVhostBlk *proc)
{
    if (!proc)
        return;

    g_free(proc->socketPath);
    g_free(proc->pidfile);
    g_free(proc->mappingName);
    g_free(proc);
}
