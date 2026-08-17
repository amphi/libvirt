#pragma once

#include "domain_conf.h"
#include "vircommand.h"

#define CH_LUKS_VHOST_BLK_DRIVER "luks-vhost-blk"
#define CH_LUKS_VHOST_BLK_BINARY "luks-vhost-blk"

struct _virCHLuksVhostBlk {
    virDomainDiskDef *disk;

    char *socketPath;
    char *pidfile;
    char *mappingName;
    pid_t pid;
};

typedef struct _virCHLuksVhostBlk virCHLuksVhostBlk;

bool
virCHDiskUsesLuksVhostBlk(const virDomainDiskDef *disk);

char *
virCHLuksVhostBlkSocketPath(const char *stateDir,
                            const virDomainDef *def,
                            const virDomainDiskDef *disk);

virCHLuksVhostBlk *
virCHLuksVhostBlkNew(const char *stateDir,
                     const virDomainDef *def,
                     virDomainDiskDef *disk);

char *
virCHLuksVhostBlkCreateKeyFile(virCHLuksVhostBlk *proc,
                               const char *stateDir);

virCommand *
virCHLuksVhostBlkBuildCommand(virCHLuksVhostBlk *proc,
                              const char *keyPath,
                              bool migrationDestination);

void
virCHLuksVhostBlkFree(virCHLuksVhostBlk *proc);

G_DEFINE_AUTOPTR_CLEANUP_FUNC(virCHLuksVhostBlk,
                              virCHLuksVhostBlkFree);
