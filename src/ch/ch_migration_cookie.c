#include <config.h>
#include <unistd.h>

#include "ch_driver.h"
#include "ch_luks_vhost_blk.h"
#include "ch_migration_cookie.h"

#include "viralloc.h"
#include "virbuffer.h"
#include "virerror.h"
#include "virlog.h"
#include "virutil.h"
#include "virxml.h"

#define VIR_FROM_THIS VIR_FROM_CH

VIR_LOG_INIT("ch.ch_alias");

chMigrationCookie *
chMigrationCookieNew(const virDomainDef *def,
                     const char *stateDir)
{
    g_autoptr(chMigrationCookie) migration_cookie = g_new0(chMigrationCookie, 1);
    size_t i;

    migration_cookie->nnets = def->nnets;
    migration_cookie->net = g_new0(chMigrationCookieNetData, def->nnets);

    for (i = 0; i < def->nnets; i++) {
        if (def->nets[i]->info.alias) {
            migration_cookie->net[i].alias = g_strdup(def->nets[i]->info.alias);
        }
    }

    for (i = 0; i < def->ndisks; i++) {
        virDomainDiskDef *disk = def->disks[i];
        chMigrationCookieDiskData *data;

        if (!virCHDiskUsesLuksVhostBlk(disk))
            continue;

        VIR_EXPAND_N(migration_cookie->disks,
                     migration_cookie->ndisks,
                     1);

        data = &migration_cookie->disks[migration_cookie->ndisks - 1];
        data->index = i;
        data->alias = g_strdup(disk->info.alias);
        data->target = g_strdup(disk->dst);
        data->socketPath =
            virCHLuksVhostBlkSocketPath(stateDir,
                                        def,
                                        disk);

        if (!data->target || !data->socketPath)
            return NULL;
    }

    return g_steal_pointer(&migration_cookie);
}

void
chMigrationCookieFree(chMigrationCookie *migration_cookie)
{
    size_t i;

    if (!migration_cookie) {
        return;
    }

    for (i = 0; i < migration_cookie->nnets; i++) {
        if (migration_cookie->net[i].alias) {
            g_free(migration_cookie->net[i].alias);
        }
    }

    for (i = 0; i < migration_cookie->ndisks; i++) {
        g_free(migration_cookie->disks[i].alias);
        g_free(migration_cookie->disks[i].target);
        g_free(migration_cookie->disks[i].socketPath);
    }

    g_free(migration_cookie->net);
    g_free(migration_cookie->disks);
    g_free(migration_cookie);
}

int
chMigrationCookieXMLFormat(virBuffer *buf,
                           chMigrationCookie *migration_cookie)
{
    size_t i;

    virBufferAddLit(buf, "<ch-migration>\n");
    virBufferAdjustIndent(buf, 2);
    virBufferAddLit(buf, "<network-aliases>\n");
    virBufferAdjustIndent(buf, 2);

    for (i = 0; i < migration_cookie->nnets; i++) {
        if (migration_cookie->net[i].alias) {
            virBufferAsprintf(buf, "<interface index='%zu' alias='%s'/>\n",
                              i, migration_cookie->net[i].alias);
        } else {
            virBufferAsprintf(buf, "<interface index='%zu'/>\n", i);
        }
    }

    virBufferAdjustIndent(buf, -2);
    virBufferAddLit(buf, "</network-aliases>\n");

    virBufferAddLit(buf, "<managed-disks>\n");
    virBufferAdjustIndent(buf, 2);

    for (i = 0; i < migration_cookie->ndisks; i++) {
        chMigrationCookieDiskData *disk = &migration_cookie->disks[i];
        g_auto(virBuffer) attrBuf = VIR_BUFFER_INITIALIZER;

        virBufferAsprintf(&attrBuf, " index='%u'", disk->index);
        virBufferEscapeString(&attrBuf, " alias='%s'", disk->alias);
        virBufferEscapeString(&attrBuf, " target='%s'", disk->target);
        virBufferEscapeString(&attrBuf, " socket='%s'", disk->socketPath);

        virXMLFormatElement(buf, "disk", &attrBuf, NULL);
    }

    virBufferAdjustIndent(buf, -2);
    virBufferAddLit(buf, "</managed-disks>\n");

    virBufferAdjustIndent(buf, -2);
    virBufferAddLit(buf, "</ch-migration>\n");
    return 0;
}

static int
chMigrationCookieParseNetworks(xmlXPathContextPtr ctxt,
                               chMigrationCookie *cookie)
{
    g_autofree xmlNodePtr *interfaces = NULL;
    int n;
    size_t i;

    if ((n = virXPathNodeSet("./network-aliases/interface",
                             ctxt,
                             &interfaces)) < 0)
        return -1;

    cookie->nnets = n;
    cookie->net = g_new0(chMigrationCookieNetData, cookie->nnets);

    for (i = 0; i < n; i++) {
        unsigned int index;

        ctxt->node = interfaces[i];

        if (virXPathUInt("string(@index)", ctxt, &index) < 0)
            return -1;

        if (index >= cookie->nnets) {
            virReportError(VIR_ERR_XML_ERROR,
                           _("network index %1$u is out of range"),
                           index);
            return -1;
        }

        cookie->net[index].alias = virXMLPropString(ctxt->node, "alias");
    }

    return 0;
}

static int
chMigrationCookieParseDisks(xmlXPathContextPtr ctxt,
                            chMigrationCookie *cookie)
{
    g_autofree xmlNodePtr *disks = NULL;
    int n;
    size_t i;
    size_t j;

    if ((n = virXPathNodeSet("./managed-disks/disk",
                             ctxt,
                             &disks)) < 0)
        return -1;

    cookie->ndisks = n;
    cookie->disks = g_new0(chMigrationCookieDiskData, cookie->ndisks);

    for (i = 0; i < n; i++) {
        chMigrationCookieDiskData *data = &cookie->disks[i];

        ctxt->node = disks[i];

        if (virXPathUInt("string(@index)", ctxt, &data->index) < 0)
            return -1;

        data->alias = virXMLPropString(ctxt->node, "alias");
        data->target = virXMLPropString(ctxt->node, "target");
        data->socketPath = virXMLPropString(ctxt->node, "socket");

        if (!data->target || !data->socketPath) {
            virReportError(VIR_ERR_XML_ERROR, "%s",
                           _("managed disk migration entry requires "
                             "target and socket attributes"));
            return -1;
        }

        for (j = 0; j < i; j++) {
            if (cookie->disks[j].index == data->index) {
                virReportError(VIR_ERR_XML_ERROR,
                               _("duplicate managed disk index %1$u"),
                               data->index);
                return -1;
            }
        }
    }

    return 0;
}


static chMigrationCookie *
chMigrationCookieXMLParse(xmlXPathContextPtr ctxt)
{
    g_autoptr(chMigrationCookie) migration_cookie = g_new0(chMigrationCookie, 1);
    VIR_XPATH_NODE_AUTORESTORE(ctxt)

    if (chMigrationCookieParseNetworks(ctxt, migration_cookie) < 0)
        return NULL;

    ctxt->node = ctxt->doc->children;

    if (chMigrationCookieParseDisks(ctxt, migration_cookie) < 0)
        return NULL;

    return g_steal_pointer(&migration_cookie);
}

chMigrationCookie *
chMigrationCookieParse(const char *cookiein, int cookieinlen)
{
    g_autoptr(xmlDoc) doc = NULL;
    g_autoptr(xmlXPathContext) ctxt = NULL;
    g_autoptr(chMigrationCookie) migration_cookie = NULL;

    if (!cookiein && !cookieinlen)
        return NULL;
    if (!cookiein && cookieinlen) {
        virReportError(VIR_ERR_INTERNAL_ERROR, "%s",
                       _("Migration cookie length provided with NULL pointer"));
        return NULL;
    }

    if (cookiein && !cookieinlen) {
        virReportError(VIR_ERR_INTERNAL_ERROR, "%s",
                       _("Migration cookie pointer provided with length of zero"));
        return NULL;
    }

    if (cookiein[cookieinlen - 1] != '\0') {
        virReportError(VIR_ERR_INTERNAL_ERROR, "%s",
                       _("Migration cookie was not NULL terminated"));
        return NULL;
    }

    VIR_DEBUG("xml=%s", NULLSTR(cookiein));

    if (!(doc = virXMLParseStringCtxt(cookiein, _("(ch_migration_cookie)"), &ctxt)))
        return NULL;

    migration_cookie = chMigrationCookieXMLParse(ctxt);

    if (!migration_cookie) {
        virReportError(VIR_ERR_INTERNAL_ERROR, "%s",
                       _("Migration cookie parsing failed"));
        return NULL;
    }

    return g_steal_pointer(&migration_cookie);
}
