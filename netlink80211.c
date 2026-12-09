/* netlink80211.c - see netlink80211.h
 *
 * Minimal generic-netlink client for nl80211: resolves the family, dumps
 * NL80211_CMD_GET_WIPHY (bands/frequencies, supported interface types) and
 * NL80211_CMD_GET_INTERFACE (netdevs and their PHY), and prints a report.
 */
#define _GNU_SOURCE
#include "netlink80211.h"

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <dirent.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <net/if.h>
#include <linux/sockios.h>
#include <linux/netlink.h>
#include <linux/genetlink.h>
#include <linux/nl80211.h>

/* ---- model ---- */
typedef struct { int freq; int chan; } fq_t;
typedef struct {
    int idx; char name[32]; char driver[48];
    fq_t fq[512]; int nfq;
    int monitor;
} wiphy_t;
typedef struct { char name[32]; int ifindex, wiphy; unsigned iftype; } iface_t;

static wiphy_t W[64]; static int nW;
static iface_t I[128]; static int nI;

static wiphy_t *wiphy_get(int idx)
{
    for (int i=0;i<nW;i++) if (W[i].idx==idx) return &W[i];
    if (nW>=64) return NULL;
    wiphy_t *w=&W[nW++]; memset(w,0,sizeof(*w)); w->idx=idx;
    snprintf(w->name,sizeof(w->name),"phy%d",idx);
    return w;
}

/* ---- netlink plumbing ---- */
#define NLA_HDR ((int)NLA_ALIGN(sizeof(struct nlattr)))

static void put_attr(struct nlmsghdr *nh, int maxlen, int type, int len, const void *data)
{
    struct nlattr *a = (struct nlattr *)((char *)nh + NLMSG_ALIGN(nh->nlmsg_len));
    int alen = NLA_HDRLEN + len;
    if (NLMSG_ALIGN(nh->nlmsg_len) + NLA_ALIGN(alen) > (unsigned)maxlen) return;
    a->nla_type = type; a->nla_len = alen;
    if (len && data) memcpy((char *)a + NLA_HDRLEN, data, len);
    nh->nlmsg_len = NLMSG_ALIGN(nh->nlmsg_len) + NLA_ALIGN(alen);
}

/* iterate attributes in [data, data+len) */
#define FOR_ATTR(pos, data, len) \
    for (pos=(struct nlattr*)(data); \
         (char*)pos + NLA_HDRLEN <= (char*)(data)+(len) && (char*)pos + (pos)->nla_len <= (char*)(data)+(len) && (pos)->nla_len>=NLA_HDRLEN; \
         pos=(struct nlattr*)((char*)pos + NLA_ALIGN((pos)->nla_len)))

static void *attr_data(struct nlattr *a){ return (char*)a + NLA_HDRLEN; }
static int   attr_len(struct nlattr *a){ return a->nla_len - NLA_HDRLEN; }
static uint32_t attr_u32(struct nlattr *a){ uint32_t v=0; memcpy(&v,attr_data(a),sizeof(v)<(size_t)attr_len(a)?sizeof(v):(size_t)attr_len(a)); return v; }

static int nl_open(void)
{
    int fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_GENERIC);
    if (fd < 0) return -1;
    int rb = 1<<20; setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rb, sizeof(rb));
    struct sockaddr_nl sa; memset(&sa,0,sizeof(sa)); sa.nl_family=AF_NETLINK;
    if (bind(fd,(struct sockaddr*)&sa,sizeof(sa))<0){ close(fd); return -1; }
    return fd;
}

/* resolve the nl80211 generic-netlink family id */
static int resolve_family(int fd)
{
    char buf[512]; memset(buf,0,sizeof(buf));
    struct nlmsghdr *nh = (struct nlmsghdr*)buf;
    nh->nlmsg_len = NLMSG_LENGTH(GENL_HDRLEN);
    nh->nlmsg_type = GENL_ID_CTRL;
    nh->nlmsg_flags = NLM_F_REQUEST;
    nh->nlmsg_seq = 1;
    struct genlmsghdr *gh = (struct genlmsghdr*)NLMSG_DATA(nh);
    gh->cmd = CTRL_CMD_GETFAMILY; gh->version = 1;
    const char *name = "nl80211";
    put_attr(nh, sizeof(buf), CTRL_ATTR_FAMILY_NAME, strlen(name)+1, name);
    if (send(fd, nh, nh->nlmsg_len, 0) < 0) return -1;

    char rb[8192];
    int n = recv(fd, rb, sizeof(rb), 0);
    if (n < 0) return -1;
    for (struct nlmsghdr *r=(struct nlmsghdr*)rb; NLMSG_OK(r,(unsigned)n); r=NLMSG_NEXT(r,n)) {
        if (r->nlmsg_type==NLMSG_ERROR) return -1;
        struct genlmsghdr *g = (struct genlmsghdr*)NLMSG_DATA(r);
        struct nlattr *a;
        void *ad = (char*)g + GENL_HDRLEN;
        int al = r->nlmsg_len - NLMSG_LENGTH(GENL_HDRLEN);
        FOR_ATTR(a, ad, al)
            if (a->nla_type==CTRL_ATTR_FAMILY_ID) return (int)(*(uint16_t*)attr_data(a));
    }
    return -1;
}

static int freq_to_chan(int f)
{
    if (f==2484) return 14;
    if (f>=2412 && f<=2472) return (f-2407)/5;
    if (f>=5000 && f<5900) return (f-5000)/5;
    if (f>=5955 && f<=7115) return (f-5950)/5;         /* 6 GHz */
    if (f>=58000) return (f-56160)/2160;               /* 60 GHz */
    return 0;
}
/* parse one GET_WIPHY message */
static void parse_wiphy(struct nlmsghdr *r)
{
    struct genlmsghdr *g = (struct genlmsghdr*)NLMSG_DATA(r);
    void *ad=(char*)g+GENL_HDRLEN; int al=r->nlmsg_len-NLMSG_LENGTH(GENL_HDRLEN);
    struct nlattr *a; int idx=-1;
    /* first pass: wiphy index */
    FOR_ATTR(a, ad, al) if (a->nla_type==NL80211_ATTR_WIPHY) idx=(int)attr_u32(a);
    if (idx<0) return;
    wiphy_t *w = wiphy_get(idx);
    if (!w) return;
    FOR_ATTR(a, ad, al) {
        if (a->nla_type==NL80211_ATTR_WIPHY_NAME) {
            snprintf(w->name,sizeof(w->name),"%.*s",attr_len(a),(char*)attr_data(a));
        } else if (a->nla_type==NL80211_ATTR_SUPPORTED_IFTYPES) {
            struct nlattr *t;
            FOR_ATTR(t, attr_data(a), attr_len(a))
                if (t->nla_type==NL80211_IFTYPE_MONITOR) w->monitor=1;
        } else if (a->nla_type==NL80211_ATTR_WIPHY_BANDS) {
            struct nlattr *band;
            FOR_ATTR(band, attr_data(a), attr_len(a)) {
                struct nlattr *bp;
                FOR_ATTR(bp, attr_data(band), attr_len(band)) {
                    if (bp->nla_type!=NL80211_BAND_ATTR_FREQS) continue;
                    struct nlattr *fr;
                    FOR_ATTR(fr, attr_data(bp), attr_len(bp)) {
                        struct nlattr *fp; int freq=0, disabled=0;
                        FOR_ATTR(fp, attr_data(fr), attr_len(fr)) {
                            if (fp->nla_type==NL80211_FREQUENCY_ATTR_FREQ) freq=(int)attr_u32(fp);
                            else if (fp->nla_type==NL80211_FREQUENCY_ATTR_DISABLED) disabled=1;
                        }
                        if (freq && !disabled && w->nfq<512) {
                            int dup=0; for(int i=0;i<w->nfq;i++) if(w->fq[i].freq==freq){dup=1;break;}
                            if (!dup){ w->fq[w->nfq].freq=freq; w->fq[w->nfq].chan=freq_to_chan(freq); w->nfq++; }
                        }
                    }
                }
            }
        }
    }
}

static const char *iftype_name(unsigned t)
{
    switch (t) {
        case NL80211_IFTYPE_ADHOC: return "ad-hoc";
        case NL80211_IFTYPE_STATION: return "managed";
        case NL80211_IFTYPE_AP: return "AP";
        case NL80211_IFTYPE_AP_VLAN: return "AP-vlan";
        case NL80211_IFTYPE_MONITOR: return "monitor";
        case NL80211_IFTYPE_MESH_POINT: return "mesh";
        case NL80211_IFTYPE_P2P_CLIENT: return "p2p-client";
        case NL80211_IFTYPE_P2P_GO: return "p2p-go";
        default: return "?";
    }
}
static void parse_iface(struct nlmsghdr *r)
{
    struct genlmsghdr *g = (struct genlmsghdr*)NLMSG_DATA(r);
    void *ad=(char*)g+GENL_HDRLEN; int al=r->nlmsg_len-NLMSG_LENGTH(GENL_HDRLEN);
    struct nlattr *a; if (nI>=128) return;
    iface_t *f=&I[nI]; memset(f,0,sizeof(*f)); f->wiphy=-1;
    int got=0;
    FOR_ATTR(a, ad, al) {
        if (a->nla_type==NL80211_ATTR_IFNAME){ snprintf(f->name,sizeof(f->name),"%.*s",attr_len(a),(char*)attr_data(a)); got=1; }
        else if (a->nla_type==NL80211_ATTR_IFINDEX) f->ifindex=(int)attr_u32(a);
        else if (a->nla_type==NL80211_ATTR_WIPHY) f->wiphy=(int)attr_u32(a);
        else if (a->nla_type==NL80211_ATTR_IFTYPE) f->iftype=attr_u32(a);
    }
    if (got) nI++;
}

/* dump a command, dispatching each message to cb */
static int nl_dump(int fd, int family, int cmd, int split, void(*cb)(struct nlmsghdr*))
{
    char buf[256]; memset(buf,0,sizeof(buf));
    struct nlmsghdr *nh=(struct nlmsghdr*)buf;
    nh->nlmsg_len=NLMSG_LENGTH(GENL_HDRLEN);
    nh->nlmsg_type=family;
    nh->nlmsg_flags=NLM_F_REQUEST|NLM_F_DUMP;
    nh->nlmsg_seq=2;
    struct genlmsghdr *gh=(struct genlmsghdr*)NLMSG_DATA(nh);
    gh->cmd=cmd; gh->version=0;
    if (split) put_attr(nh, sizeof(buf), NL80211_ATTR_SPLIT_WIPHY_DUMP, 0, NULL);
    if (send(fd, nh, nh->nlmsg_len, 0) < 0) return -1;

    char *rb = malloc(1<<17);
    if (!rb) return -1;
    int done=0;
    while (!done) {
        int n = recv(fd, rb, 1<<17, 0);
        if (n <= 0) break;
        for (struct nlmsghdr *r=(struct nlmsghdr*)rb; NLMSG_OK(r,(unsigned)n); r=NLMSG_NEXT(r,n)) {
            if (r->nlmsg_type==NLMSG_DONE){ done=1; break; }
            if (r->nlmsg_type==NLMSG_ERROR){ done=1; break; }
            cb(r);
            if (!(r->nlmsg_flags & NLM_F_MULTI)) { done=1; }
        }
    }
    free(rb);
    return 0;
}

static void read_driver(wiphy_t *w)
{
    char p[256], t[256];
    snprintf(p,sizeof(p),"/sys/class/ieee80211/%s/device/driver",w->name);
    ssize_t n=readlink(p,t,sizeof(t)-1);
    if (n>0){ t[n]=0; char *b=strrchr(t,'/'); snprintf(w->driver,sizeof(w->driver),"%.*s",(int)sizeof(w->driver)-1,b?b+1:t); }
}

/* print channels for one band compactly, compressing runs (e.g. "36-48,52") */
static void print_band(const char *label, wiphy_t *w, int lo, int hi)
{
    int ch[512], n=0, fmin=1<<30, fmax=0;
    for (int i=0;i<w->nfq;i++) if (w->fq[i].freq>=lo && w->fq[i].freq<hi) {
        ch[n++]=w->fq[i].chan;
        if (w->fq[i].freq<fmin) fmin=w->fq[i].freq;
        if (w->fq[i].freq>fmax) fmax=w->fq[i].freq;
    }
    if (!n) return;
    for (int i=0;i<n;i++) for (int j=i+1;j<n;j++) if (ch[j]<ch[i]){int t=ch[i];ch[i]=ch[j];ch[j]=t;}
    printf("    %-8s ch ", label);
    int i=0;
    while (i<n) {
        int s=i; while (i+1<n && ch[i+1]==ch[i]+1) i++;
        if (ch[s]==ch[i]) printf("%d", ch[s]); else printf("%d-%d", ch[s], ch[i]);
        i++; if (i<n) printf(",");
    }
    printf("  (%d-%d MHz, %d channels)\n", fmin, fmax, n);
}

int wifi_list_interfaces(void)
{
    int fd = nl_open();
    int fam = fd>=0 ? resolve_family(fd) : -1;
    if (fd<0 || fam<0) {
        if (fd>=0) close(fd);
        /* fallback: list wireless netdevs from sysfs */
        printf("Wireless interfaces (nl80211 unavailable; limited info):\n");
        DIR *d=opendir("/sys/class/net"); struct dirent *de; int any=0;
        if (d){ while((de=readdir(d))){ char p[300]; snprintf(p,sizeof(p),"/sys/class/net/%s/phy80211",de->d_name);
            if (access(p,F_OK)==0){ printf("  %s\n", de->d_name); any=1; } } closedir(d); }
        if (!any) printf("  (none found)\n");
        return -1;
    }
    nl_dump(fd, fam, NL80211_CMD_GET_WIPHY, 1, parse_wiphy);
    nl_dump(fd, fam, NL80211_CMD_GET_INTERFACE, 0, parse_iface);
    close(fd);
    for (int i=0;i<nW;i++) read_driver(&W[i]);

    printf("Wireless interfaces and operable bands/channels (via nl80211):\n\n");
    if (nW==0) { printf("  (no Wi-Fi PHYs found)\n"); return 0; }
    for (int i=0;i<nW;i++) {
        wiphy_t *w=&W[i];
        printf("%s%s%s  monitor=%s\n", w->name,
               w->driver[0]?"  driver=":"", w->driver,
               w->monitor?"yes":"NO");
        /* interfaces on this PHY */
        printf("    interfaces:");
        int any=0;
        for (int j=0;j<nI;j++) if (I[j].wiphy==w->idx){ printf(" %s (%s)", I[j].name, iftype_name(I[j].iftype)); any=1; }
        printf("%s\n", any?"":" (none)");
        print_band("2.4 GHz", w, 2400, 2500);
        print_band("5 GHz",   w, 2500, 5925);
        print_band("6 GHz",   w, 5925, 7125);
        print_band("60 GHz",  w, 7125, 70000);
        printf("\n");
    }
    printf("Monitor-capable PHYs can be used with wifi-collector -i <iface>.\n"
           "wifi-collector will switch the interface to monitor mode for you and\n"
           "restore it on exit; or do it by hand with:\n"
           "  sudo iw dev <iface> set monitor control    (or add a mon0 vif)\n");
    return 0;
}

/* ---- monitor-mode switching ---- */

/* bring interface up (up=1) or down (up=0) via SIOCSIFFLAGS */
static int iface_set_up(const char *name, int up)
{
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) return -1;
    struct ifreq ifr; memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, IFNAMSIZ, "%s", name);
    if (ioctl(s, SIOCGIFFLAGS, &ifr) < 0) { close(s); return -1; }
    if (up) ifr.ifr_flags |= IFF_UP; else ifr.ifr_flags &= ~IFF_UP;
    int r = ioctl(s, SIOCSIFFLAGS, &ifr);
    close(s);
    return r < 0 ? -1 : 0;
}

/* NL80211_CMD_SET_INTERFACE: set ifname's type; returns 0 on ACK, -1 otherwise */
static int nl_set_iftype(const char *ifname, unsigned iftype)
{
    int fd = nl_open();
    if (fd < 0) return -1;
    int fam = resolve_family(fd);
    unsigned ifindex = if_nametoindex(ifname);
    if (fam < 0 || !ifindex) { close(fd); return -1; }

    char buf[256]; memset(buf, 0, sizeof(buf));
    struct nlmsghdr *nh = (struct nlmsghdr*)buf;
    nh->nlmsg_len = NLMSG_LENGTH(GENL_HDRLEN);
    nh->nlmsg_type = fam;
    nh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    nh->nlmsg_seq = 3;
    struct genlmsghdr *gh = (struct genlmsghdr*)NLMSG_DATA(nh);
    gh->cmd = NL80211_CMD_SET_INTERFACE; gh->version = 0;
    uint32_t idx = ifindex, it = iftype;
    put_attr(nh, sizeof(buf), NL80211_ATTR_IFINDEX, 4, &idx);
    put_attr(nh, sizeof(buf), NL80211_ATTR_IFTYPE, 4, &it);
    if (send(fd, nh, nh->nlmsg_len, 0) < 0) { close(fd); return -1; }

    char rb[4096]; int n = recv(fd, rb, sizeof(rb), 0); int rc = -1;
    if (n > 0) {
        for (struct nlmsghdr *r=(struct nlmsghdr*)rb; NLMSG_OK(r,(unsigned)n); r=NLMSG_NEXT(r,n))
            if (r->nlmsg_type == NLMSG_ERROR) {
                struct nlmsgerr *e = (struct nlmsgerr*)NLMSG_DATA(r);
                rc = e->error ? -1 : 0;   /* error==0 is the ACK */
                break;
            }
    }
    close(fd);
    return rc;
}

/* current iftype of ifname via GET_INTERFACE dump, or -1 if not a Wi-Fi iface */
static int iface_iftype(const char *ifname)
{
    int fd = nl_open();
    if (fd < 0) return -1;
    int fam = resolve_family(fd);
    if (fam < 0) { close(fd); return -1; }
    nI = 0;
    nl_dump(fd, fam, NL80211_CMD_GET_INTERFACE, 0, parse_iface);
    close(fd);
    for (int i = 0; i < nI; i++)
        if (!strcmp(I[i].name, ifname)) return (int)I[i].iftype;
    return -1;
}

int wifi_enter_monitor(const char *ifname, int *changed, int *saved)
{
    if (changed) *changed = 0;
    if (saved) *saved = -1;
    int cur = iface_iftype(ifname);
    if (cur < 0) return -1;                 /* not a Wi-Fi interface */
    if (saved) *saved = cur;
    if (cur == NL80211_IFTYPE_MONITOR) return 0;   /* already monitor */

    iface_set_up(ifname, 0);                /* most drivers need it down */
    if (nl_set_iftype(ifname, NL80211_IFTYPE_MONITOR) != 0) {
        iface_set_up(ifname, 1);            /* restore the up state we found */
        return -1;
    }
    if (iface_set_up(ifname, 1) != 0) return -1;
    /* Re-read the type: some drivers (notably Realtek rtl88xxau) accept the
     * nl80211 command but don't actually switch, which would leave us capturing
     * in managed mode and seeing almost no data frames. Treat that as failure. */
    if (iface_iftype(ifname) != NL80211_IFTYPE_MONITOR) return -1;
    if (changed) *changed = 1;
    return 0;
}

int wifi_restore_iftype(const char *ifname, int saved)
{
    if (saved < 0) return -1;
    iface_set_up(ifname, 0);
    int r = nl_set_iftype(ifname, (unsigned)saved);
    iface_set_up(ifname, 1);
    return r;
}

/* ---- channel control ---- */

int wifi_chan_to_freq(int v)
{
    if (v >= 2400) return v;                 /* already a frequency in MHz */
    if (v >= 1 && v <= 13) return 2407 + v*5;
    if (v == 14) return 2484;
    if (v >= 36 && v <= 196) return 5000 + v*5;
    return 0;
}

/* One SET_CHANNEL attempt. use_width=0 sends the legacy WIPHY_CHANNEL_TYPE
 * attribute; use_width=1 sends the modern CHANNEL_WIDTH/CENTER_FREQ1 pair that
 * some drivers (e.g. Realtek rtl88xxau) require instead. Returns the netlink
 * error (0 = ok, negative errno on refusal), or -EIO if there was no reply. */
static int nl_channel_try(int fd, int fam, unsigned ifindex, uint32_t freq, int use_width)
{
    char buf[256]; memset(buf, 0, sizeof(buf));
    struct nlmsghdr *nh = (struct nlmsghdr*)buf;
    nh->nlmsg_len = NLMSG_LENGTH(GENL_HDRLEN);
    nh->nlmsg_type = fam;
    nh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    nh->nlmsg_seq = 4;
    struct genlmsghdr *gh = (struct genlmsghdr*)NLMSG_DATA(nh);
    gh->cmd = NL80211_CMD_SET_CHANNEL; gh->version = 0;
    uint32_t idx = ifindex;
    put_attr(nh, sizeof(buf), NL80211_ATTR_IFINDEX, 4, &idx);
    put_attr(nh, sizeof(buf), NL80211_ATTR_WIPHY_FREQ, 4, &freq);
    if (use_width) {
        uint32_t w = NL80211_CHAN_WIDTH_20_NOHT, c1 = freq;
        put_attr(nh, sizeof(buf), NL80211_ATTR_CHANNEL_WIDTH, 4, &w);
        put_attr(nh, sizeof(buf), NL80211_ATTR_CENTER_FREQ1, 4, &c1);
    } else {
        uint32_t noht = NL80211_CHAN_NO_HT;
        put_attr(nh, sizeof(buf), NL80211_ATTR_WIPHY_CHANNEL_TYPE, 4, &noht);
    }
    if (send(fd, nh, nh->nlmsg_len, 0) < 0) return -errno;
    char rb[4096]; int n = recv(fd, rb, sizeof(rb), 0);
    if (n <= 0) return -EIO;
    for (struct nlmsghdr *r=(struct nlmsghdr*)rb; NLMSG_OK(r,(unsigned)n); r=NLMSG_NEXT(r,n))
        if (r->nlmsg_type == NLMSG_ERROR) {
            struct nlmsgerr *e = (struct nlmsgerr*)NLMSG_DATA(r);
            return e->error;                 /* 0 on ACK, negative errno on refusal */
        }
    return 0;
}

/* Returns 0 on success, else the negative errno the driver reported (so the
 * caller can print a real reason instead of guessing "need root?"). */
int wifi_set_channel(const char *ifname, int freq_mhz)
{
    if (freq_mhz <= 0) return -EINVAL;
    int fd = nl_open();
    if (fd < 0) return -EIO;
    int fam = resolve_family(fd);
    unsigned ifindex = if_nametoindex(ifname);
    if (fam < 0 || !ifindex) { close(fd); return -ENODEV; }

    int rc = nl_channel_try(fd, fam, ifindex, (uint32_t)freq_mhz, 0);
    if (rc != 0)                              /* driver may reject legacy CHANNEL_TYPE */
        rc = nl_channel_try(fd, fam, ifindex, (uint32_t)freq_mhz, 1);
    close(fd);
    return rc;
}

static int freq_band_id(int f)
{
    if (f < 2500) return WIFI_BAND_24;
    if (f < 5925) return WIFI_BAND_5;
    if (f < 7125) return WIFI_BAND_6;
    return -1;
}

int wifi_list_freqs(const char *ifname, int band, int *out, int max)
{
    int fd = nl_open();
    if (fd < 0) return -1;
    int fam = resolve_family(fd);
    if (fam < 0) { close(fd); return -1; }
    nW = 0; nI = 0;
    nl_dump(fd, fam, NL80211_CMD_GET_WIPHY, 1, parse_wiphy);
    nl_dump(fd, fam, NL80211_CMD_GET_INTERFACE, 0, parse_iface);
    close(fd);

    int wiphy = -1;
    for (int i = 0; i < nI; i++) if (!strcmp(I[i].name, ifname)) wiphy = I[i].wiphy;
    if (wiphy < 0) return -1;
    wiphy_t *w = NULL;
    for (int i = 0; i < nW; i++) if (W[i].idx == wiphy) { w = &W[i]; break; }
    if (!w) return 0;

    int n = 0;
    for (int i = 0; i < w->nfq && n < max; i++) {
        int f = w->fq[i].freq;
        if (band == WIFI_BAND_ANY || freq_band_id(f) == band) out[n++] = f;
    }
    return n;
}
