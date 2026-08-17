#include <config.h>

#include "ch_luks_vhost_blk.h"

#include "libvirt/libvirt.h"
#include "virlog.h"
#include "virpidfile.h"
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
