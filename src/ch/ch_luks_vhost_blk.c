#include <config.h>
#include <fcntl.h>
#include <unistd.h>

#include "ch_luks_vhost_blk.h"

#include "ch_domain.h"

#include "datatypes.h"
#include "driver.h"
#include "libvirt/libvirt.h"
#include "virerror.h"
#include "virfile.h"
#include "viridentity.h"
#include "virlog.h"
#include "virpidfile.h"
#include "virprocess.h"
#include "virsecret.h"
#include "virsecureerase.h"
#include "virtime.h"
#include "virutil.h"
#include "viruuid.h"

#if defined(__linux__)
# include <linux/capability.h>
#endif

#define VIR_FROM_THIS VIR_FROM_CH
#define CH_LUKS_VHOST_BLK_START_TIMEOUT (5 * 1000)

VIR_LOG_INIT("ch.ch_luks_vhost_blk");

static void
virCHLuksVhostBlkUnlink(const char *path)
{
    if (!path)
        return;

    if (unlink(path) < 0 && errno != ENOENT)
        VIR_WARN("Unable to remove luks-vhost-blk runtime file '%s': %s",
                 path, g_strerror(errno));
}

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
    virCommandAllowCap(cmd, CAP_SYS_ADMIN);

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

static void
virCHLuksVhostBlkStop(virCHLuksVhostBlk *proc)
{
    virErrorPtr origError = NULL;

    if (!proc)
        return;

    virErrorPreserveLast(&origError);

    if (proc->pid > 0 &&
        virProcessKill(proc->pid, 0) == 0) {
        VIR_DEBUG("Stopping luks-vhost-blk process %lld",
                  (long long) proc->pid);

        if (virProcessKillPainfully(proc->pid, true) < 0)
            VIR_WARN("Unable to stop luks-vhost-blk process %lld",
                     (long long) proc->pid);
    }

    proc->pid = -1;

    virCHLuksVhostBlkUnlink(proc->pidfile);
    virCHLuksVhostBlkUnlink(proc->socketPath);

    virErrorRestore(&origError);
}

static int
virCHLuksVhostBlkStart(virCHLuksVhostBlk *proc,
                       const char *stateDir,
                       int logfile,
                       bool migrationDestination)
{
    g_autoptr(virCommand) cmd = NULL;
    g_autofree char *keyPath = NULL;
    virTimeBackOffVar timebackoff;
    int rc;

    if (virPidFileForceCleanupPath(proc->pidfile) < 0) {
        virReportError(VIR_ERR_OPERATION_FAILED,
                       _("unable to clean stale luks-vhost-blk PID file '%1$s'"),
                       proc->pidfile);
        return -1;
    }

    if (unlink(proc->socketPath) < 0 && errno != ENOENT) {
        virReportSystemError(errno,
                             _("unable to remove stale luks-vhost-blk "
                               "socket '%1$s'"),
                             proc->socketPath);
        return -1;
    }

    if (!migrationDestination) {
        keyPath = virCHLuksVhostBlkCreateKeyFile(proc, stateDir);
        if (!keyPath)
            return -1;
    }

    cmd = virCHLuksVhostBlkBuildCommand(proc,
                                        keyPath,
                                        migrationDestination);
    if (!cmd)
        goto error;

    virCommandSetOutputFD(cmd, &logfile);
    virCommandSetErrorFD(cmd, &logfile);

    if (virCommandRun(cmd, NULL) < 0)
        goto error;

    if ((rc = virPidFileReadPath(proc->pidfile, &proc->pid)) < 0) {
        virReportSystemError(-rc,
                             _("unable to read luks-vhost-blk PID file '%1$s'"),
                             proc->pidfile);
        goto error;
    }

    if (virTimeBackOffStart(&timebackoff, 1, CH_LUKS_VHOST_BLK_START_TIMEOUT) < 0)
        goto error;

    while (virTimeBackOffWait(&timebackoff)) {
        if (virFileExists(proc->socketPath)) {
            if (keyPath &&
                unlink(keyPath) < 0 &&
                errno != ENOENT) {
                virReportSystemError(errno,
                                     _("unable to remove temporary "
                                       "luks-vhost-blk key file '%1$s'"),
                                     keyPath);
                goto error;
            }

            VIR_DEBUG("luks-vhost-blk process %lld is ready on '%s'",
                      (long long) proc->pid,
                      proc->socketPath);
            return 0;
        }

        if (virProcessKill(proc->pid, 0) < 0) {
            virReportError(VIR_ERR_OPERATION_FAILED,
                           _("luks-vhost-blk process for disk '%1$s' "
                             "exited before creating socket '%2$s'"),
                           proc->disk->dst,
                           proc->socketPath);
            goto error;
        }
    }

    virReportError(VIR_ERR_OPERATION_TIMEOUT,
                   _("timed out waiting for luks-vhost-blk "
                     "socket '%1$s'"),
                   proc->socketPath);

 error:
    if (keyPath)
        virCHLuksVhostBlkUnlink(keyPath);

    virCHLuksVhostBlkStop(proc);
    return -1;
}

int
virCHLuksVhostBlkStartAll(virCHDriver *driver,
                          virDomainObj *vm,
                          int logfile,
                          bool migrationDestination)
{
    virCHDomainObjPrivate *priv = CH_DOMAIN_PRIVATE(vm);
    g_autoptr(virCHDriverConfig) cfg = virCHDriverGetConfig(driver);
    size_t i;

    if (priv->luksVhostBlk->len != 0) {
        virReportError(VIR_ERR_INTERNAL_ERROR, "%s",
                       _("luks-vhost-blk processes are already initialized"));
        return -1;
    }

    for (i = 0; i < vm->def->ndisks; i++) {
        g_autoptr(virCHLuksVhostBlk) proc = NULL;
        virDomainDiskDef *disk = vm->def->disks[i];

        if (!virCHDiskUsesLuksVhostBlk(disk))
            continue;

        proc = virCHLuksVhostBlkNew(cfg->stateDir,
                                   vm->def,
                                   disk);
        if (!proc)
            goto error;

        if (virCHLuksVhostBlkStart(proc,
                                  cfg->stateDir,
                                  logfile,
                                  migrationDestination) < 0)
            goto error;

        g_ptr_array_add(priv->luksVhostBlk,
                        g_steal_pointer(&proc));
    }

    return 0;

 error:
    virCHLuksVhostBlkStopAll(vm);
    return -1;
}

int
virCHLuksVhostBlkReconnectAll(virCHDriver *driver,
                              virDomainObj *vm)
{
    virCHDomainObjPrivate *priv = CH_DOMAIN_PRIVATE(vm);
    g_autoptr(virCHDriverConfig) cfg = virCHDriverGetConfig(driver);
    size_t i;

    if (priv->luksVhostBlk->len != 0) {
        virReportError(VIR_ERR_INTERNAL_ERROR, "%s",
                       _("luks-vhost-blk process state is already initialized"));
        return -1;
    }

    for (i = 0; i < vm->def->ndisks; i++) {
        g_autoptr(virCHLuksVhostBlk) proc = NULL;
        virDomainDiskDef *disk = vm->def->disks[i];
        int rc;

        if (!virCHDiskUsesLuksVhostBlk(disk))
            continue;

        proc = virCHLuksVhostBlkNew(cfg->stateDir,
                                   vm->def,
                                   disk);
        if (!proc)
            goto error;

        rc = virPidFileReadPathIfLocked(proc->pidfile,
                                        &proc->pid);
        if (rc < 0 || proc->pid <= 0) {
            virReportError(VIR_ERR_OPERATION_FAILED,
                           _("unable to reconnect to luks-vhost-blk "
                             "process for disk '%1$s'"),
                           disk->dst);
            goto error;
        }

        if (virProcessKill(proc->pid, 0) < 0) {
            virReportError(VIR_ERR_OPERATION_FAILED,
                           _("luks-vhost-blk process for disk '%1$s' "
                             "is not running"),
                           disk->dst);
            goto error;
        }

        if (!virFileExists(proc->socketPath)) {
            virReportError(VIR_ERR_OPERATION_FAILED,
                           _("luks-vhost-blk socket '%1$s' "
                             "for disk '%2$s' is missing"),
                           proc->socketPath,
                           disk->dst);
            goto error;
        }

        g_ptr_array_add(priv->luksVhostBlk,
                        g_steal_pointer(&proc));
    }

    return 0;

 error:
    g_ptr_array_set_size(priv->luksVhostBlk, 0);
    return -1;
}

void
virCHLuksVhostBlkStopAll(virDomainObj *vm)
{
    virCHDomainObjPrivate *priv = CH_DOMAIN_PRIVATE(vm);
    size_t i;

    if (!priv->luksVhostBlk)
        return;

    for (i = 0; i < priv->luksVhostBlk->len; i++) {
        virCHLuksVhostBlk *proc =
            g_ptr_array_index(priv->luksVhostBlk, i);

        virCHLuksVhostBlkStop(proc);
    }

    g_ptr_array_set_size(priv->luksVhostBlk, 0);
}

int
virCHLuksVhostBlkSetupCgroup(virDomainObj *vm,
                             virCgroup *cgroup)
{
    virCHDomainObjPrivate *priv = CH_DOMAIN_PRIVATE(vm);
    size_t i;

    for (i = 0; i < priv->luksVhostBlk->len; i++) {
        virCHLuksVhostBlk *proc =
            g_ptr_array_index(priv->luksVhostBlk, i);

        if (proc->pid <= 0) {
            virReportError(VIR_ERR_INTERNAL_ERROR,
                           _("invalid luks-vhost-blk PID for disk '%1$s'"),
                           proc->disk->dst);
            return -1;
        }

        if (virCgroupAddProcess(cgroup, proc->pid) < 0)
            return -1;
    }

    return 0;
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
