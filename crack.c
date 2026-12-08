/* crack.c - see crack.h */
#define _GNU_SOURCE
#include "crack.h"

#include <stdlib.h>
#include <string.h>
#include <ctype.h>

/* ------------------------------------------------------------------ */
/* built-in patterns                                                  */
/* ------------------------------------------------------------------ */
const char *const wd_patterns[] = {
    "password","12345678","123456789","1234567890","0000000000","00000000",
    "11111111","1234512345","123123123","987654321","qwertyuiop","password1",
    "iloveyou","abcdefgh","aaaaaaaa","1q2w3e4r","qwerty123","q1w2e3r4",
    "zxcvbnm","asdfghjkl","1qaz2wsx","password123","admin123","welcome1",
    "letmein123","changeme","internet","wireless","superman","football",
    "babygirl","princess","sunshine","iloveyou1","computer","freedom1",
    "whatever","trustno1","dragon123","monkey123","passw0rd","P@ssw0rd",
    "qazwsxedc","1q2w3e4r5t","102030405060","147258369","159357456",
    "7777777777","123321123","abc12345","a1b2c3d4","target123",
    "homewifi1","mypassword","wifipassword","networkkey","default1",
    "01234567","12345670","88888888","66666666","12341234","55555555",
    "99999999","10101010","12121212","56565656","13131313","11223344",
};
const int wd_n_patterns = (int)(sizeof(wd_patterns)/sizeof(wd_patterns[0]));

/* ------------------------------------------------------------------ */
/* rule engine                                                        */
/* ------------------------------------------------------------------ */
static int hexval(char c)
{
    if (c>='0'&&c<='9') return c-'0';
    if (c>='a'&&c<='f') return c-'a'+10;
    if (c>='A'&&c<='F') return c-'A'+10;
    return -1;
}
int wd_url_decode(const char *in, char *out, size_t outsz)
{
    size_t o = 0;
    for (const char *p = in; *p; ) {
        if (o + 1 >= outsz) return -1;
        if (p[0]=='%' && p[1] && p[2]) {
            int hi=hexval(p[1]), lo=hexval(p[2]);
            if (hi>=0 && lo>=0) { out[o++]=(char)((hi<<4)|lo); p+=3; continue; }
        }
        out[o++] = *p++;
    }
    out[o] = 0;
    return (int)o;
}

static int rpos(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'A' && c <= 'Z') return c - 'A' + 10;
    return -1;
}
static char tgl(char c) { return isupper((unsigned char)c) ? (char)tolower((unsigned char)c)
                                                           : (char)toupper((unsigned char)c); }

#define WBUF 256
#define WMAX 200                 /* hard cap on working length; keeps GCC happy */

int wd_rule_apply(const char *rule, const char *in, char *out, size_t outsz)
{
    char w[WBUF];
    size_t n = strlen(in);
    if (n > WMAX) n = WMAX;
    memcpy(w, in, n);
    w[n] = 0;

    for (const char *p = rule; *p; ) {
        char op = *p++;
        switch (op) {
            case ' ': case '\t':                 /* separators between funcs */
            case ':':                            /* nop */
                break;
            case 'l':
                for (size_t i=0;i<n;i++) w[i]=(char)tolower((unsigned char)w[i]);
                break;
            case 'u':
                for (size_t i=0;i<n;i++) w[i]=(char)toupper((unsigned char)w[i]);
                break;
            case 'c':
                if (n) {
                    w[0]=(char)toupper((unsigned char)w[0]);
                    for (size_t i=1;i<n;i++) w[i]=(char)tolower((unsigned char)w[i]);
                }
                break;
            case 'C':
                if (n) {
                    w[0]=(char)tolower((unsigned char)w[0]);
                    for (size_t i=1;i<n;i++) w[i]=(char)toupper((unsigned char)w[i]);
                }
                break;
            case 't':
                for (size_t i=0;i<n;i++) w[i]=tgl(w[i]);
                break;
            case 'T': {
                if (!*p) return 0;
                int i=rpos(*p++);
                if (i<0) return 0;
                if ((size_t)i<n) w[i]=tgl(w[i]);
                break;
            }
            case 'r':
                for (size_t i=0;i<n/2;i++) { char t=w[i]; w[i]=w[n-1-i]; w[n-1-i]=t; }
                break;
            case 'd':
                if (2*n > WMAX) return 0;
                memcpy(w+n,w,n); n*=2; w[n]=0;
                break;
            case 'f':
                if (n==0 || 2*n > WMAX) return 0;
                for (size_t i=0;i<n;i++) {
                    size_t di = n+i;
                    if (di >= WBUF) return 0;    /* explicit bound for the compiler */
                    w[di] = w[n-1-i];
                }
                n*=2; w[n]=0;
                break;
            case 'p': {
                if (!*p) return 0;
                int c=rpos(*p++);
                if (c<0 || n*(size_t)(c+1) > WMAX) return 0;
                size_t base=n;
                for (int k=0;k<c;k++) { memcpy(w+n,w,base); n+=base; }
                w[n]=0;
                break;
            }
            case '{':
                if (n) { char t=w[0]; memmove(w,w+1,n-1); w[n-1]=t; }
                break;
            case '}':
                if (n) { char t=w[n-1]; memmove(w+1,w,n-1); w[0]=t; }
                break;
            case '$': {
                char ch=*p; if (!ch) return 0; p++;
                if (n+1 > WMAX) return 0;
                w[n++]=ch; w[n]=0;
                break;
            }
            case '^': {
                char ch=*p; if (!ch) return 0; p++;
                if (n+1 > WMAX) return 0;
                memmove(w+1,w,n); w[0]=ch; n++; w[n]=0;
                break;
            }
            case '[':
                if (n) { memmove(w,w+1,n-1); n--; w[n]=0; }
                break;
            case ']':
                if (n) { n--; w[n]=0; }
                break;
            case 'D': {
                if (!*p) return 0;
                int i=rpos(*p++);
                if (i<0) return 0;
                if ((size_t)i<n) { memmove(w+i,w+i+1,n-(size_t)i-1); n--; w[n]=0; }
                break;
            }
            case 'i': {
                if (!*p) return 0;
                int i=rpos(*p++);
                char ch=*p; if (!ch) return 0; p++;
                if (i<0) return 0;
                if ((size_t)i>n) i=(int)n;
                if (n+1 > WMAX) return 0;
                memmove(w+i+1,w+i,n-(size_t)i); w[i]=ch; n++; w[n]=0;
                break;
            }
            case 'o': {
                if (!*p) return 0;
                int i=rpos(*p++);
                char ch=*p; if (!ch) return 0; p++;
                if (i<0) return 0;
                if ((size_t)i<n) w[i]=ch;
                break;
            }
            case 's': {
                char x=*p; if (!x) return 0; p++;
                char y=*p; if (!y) return 0; p++;
                for (size_t i=0;i<n;i++) if (w[i]==x) w[i]=y;
                break;
            }
            case '@': {
                char x=*p; if (!x) return 0; p++;
                size_t j=0;
                for (size_t i=0;i<n;i++) if (w[i]!=x) w[j++]=w[i];
                n=j; w[n]=0;
                break;
            }
            case 'z': {
                if (!*p) return 0;
                int c=rpos(*p++);
                if (c<0 || !n || n+(size_t)c > WMAX) return 0;
                memmove(w+c,w,n);
                char first=w[c];
                for (int k=0;k<c;k++) w[k]=first;
                n+=(size_t)c; w[n]=0;
                break;
            }
            case 'Z': {
                if (!*p) return 0;
                int c=rpos(*p++);
                if (c<0 || !n || n+(size_t)c > WMAX) return 0;
                char last=w[n-1];
                for (int k=0;k<c;k++) w[n+k]=last;
                n+=(size_t)c; w[n]=0;
                break;
            }
            case 'q': {
                if (2*n > WMAX) return 0;
                char tmp[WBUF]; size_t j=0;
                for (size_t i=0;i<n;i++) { tmp[j++]=w[i]; tmp[j++]=w[i]; }
                memcpy(w,tmp,j); n=j; w[n]=0;
                break;
            }
            case 'k':
                if (n>=2) { char t=w[0]; w[0]=w[1]; w[1]=t; }
                break;
            case 'K':
                if (n>=2) { char t=w[n-1]; w[n-1]=w[n-2]; w[n-2]=t; }
                break;
            case '*': {
                if (!*p) return 0;
                int a=rpos(*p++);
                if (!*p) return 0;
                int b=rpos(*p++);
                if (a<0 || b<0) return 0;
                if ((size_t)a<n && (size_t)b<n) { char t=w[a]; w[a]=w[b]; w[b]=t; }
                break;
            }
            default:
                return 0;                        /* unsupported function */
        }
    }
    if (n >= outsz) return 0;
    memcpy(out, w, n); out[n] = 0;
    return 1;
}

/* ------------------------------------------------------------------ */
/* mask generator                                                     */
/* ------------------------------------------------------------------ */
static char *dupset(const char *s, int len)
{
    char *b = malloc((size_t)len ? (size_t)len : 1);
    if (b && len) memcpy(b, s, (size_t)len);
    return b;
}

int wd_mask_init(wd_mask *m, const char *mask, const char *const cs[4])
{
    static const char *L="abcdefghijklmnopqrstuvwxyz";
    static const char *U="ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    static const char *D="0123456789";
    static const char *S=" !\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";
    memset(m, 0, sizeof(*m));
    const char *p = mask;
    while (*p) {
        if (m->npos >= 64) { wd_mask_free(m); return -1; }
        char *buf = NULL; int len = 0;
        if (*p == '?') {
            p++;
            char t = *p ? *p++ : 0;
            switch (t) {
                case 'l': buf=dupset(L,26); len=26; break;
                case 'u': buf=dupset(U,26); len=26; break;
                case 'd': buf=dupset(D,10); len=10; break;
                case 's': buf=dupset(S,(int)strlen(S)); len=(int)strlen(S); break;
                case 'a': { int la=26+26+10+(int)strlen(S); buf=malloc((size_t)la);
                            if(buf){ int o=0; memcpy(buf+o,L,26);o+=26; memcpy(buf+o,U,26);o+=26;
                            memcpy(buf+o,D,10);o+=10; memcpy(buf+o,S,strlen(S)); } len=la; } break;
                case 'b': { buf=malloc(256); if(buf) for(int i=0;i<256;i++) buf[i]=(char)i; len=256; } break;
                case '?': buf=dupset("?",1); len=1; break;
                case '1': case '2': case '3': case '4': {
                    const char *c = cs[t-'1'];
                    if (!c || !*c) { wd_mask_free(m); return -1; }
                    len=(int)strlen(c); buf=dupset(c,len); } break;
                default: wd_mask_free(m); return -1;
            }
        } else {
            buf = dupset(p, 1); len = 1; p++;
        }
        if (!buf) { wd_mask_free(m); return -1; }
        m->set[m->npos] = buf; m->setlen[m->npos] = len; m->idx[m->npos] = 0;
        m->npos++;
    }
    if (m->npos == 0) { wd_mask_free(m); return -1; }
    return 0;
}

int wd_mask_next(wd_mask *m, char *out, size_t outsz)
{
    if (m->done || m->npos == 0 || (size_t)m->npos >= outsz) return 0;
    for (int i = 0; i < m->npos; i++) out[i] = m->set[i][m->idx[i]];
    out[m->npos] = 0;
    int i = m->npos - 1;
    for (; i >= 0; i--) { if (++m->idx[i] < m->setlen[i]) break; m->idx[i] = 0; }
    if (i < 0) m->done = 1;
    return 1;
}

void wd_mask_free(wd_mask *m)
{
    for (int i = 0; i < 64; i++) { free(m->set[i]); m->set[i] = NULL; }
    m->npos = 0;
}

uint64_t wd_mask_count(const char *mask, const char *const cs[4])
{
    wd_mask m;
    if (wd_mask_init(&m, mask, cs) != 0) return 0;
    uint64_t k = 1;
    for (int i = 0; i < m.npos; i++) {
        if (m.setlen[i] <= 0) { k = 0; break; }
        if (k > UINT64_MAX / (uint64_t)m.setlen[i]) { k = UINT64_MAX; break; }
        k *= (uint64_t)m.setlen[i];
    }
    wd_mask_free(&m);
    return k;
}

/* ------------------------------------------------------------------ */
/* candidate pipeline                                                 */
/* ------------------------------------------------------------------ */
static int read_line(FILE *f, char *buf, size_t sz)
{
    if (!fgets(buf, (int)sz, f)) return 0;
    size_t l = strlen(buf);
    while (l && (buf[l-1]=='\n' || buf[l-1]=='\r')) buf[--l] = 0;
    return 1;
}

void wd_candgen_start(wd_candgen *g)
{
    g->phase = g->use_patterns ? 0 : 1;
    g->pat_idx = 0;
    g->file_i = 0; g->fp = NULL;
    g->rfile_i = 0; g->rfp = NULL; g->rword_valid = 0; g->rule_i = 0;
    g->mask_ready = 0; g->produced = 0;
    if (!g->lock_init) { pthread_mutex_init(&g->lock, NULL); g->lock_init = 1; }
}

/* one candidate -> out[n] if its length is a valid WPA passphrase; return 1 */
static int emit(char (*out)[64], int n, const char *cand)
{
    size_t l = strlen(cand);
    if (l < 8 || l > 63) return 0;
    memcpy(out[n], cand, l + 1);
    return 1;
}

int wd_candgen_next(wd_candgen *g, char (*out)[64], int max)
{
    int n = 0;
    char line[256], tmp[256];
    pthread_mutex_lock(&g->lock);
    while (n < max) {
        if (g->phase == 0) {                                  /* patterns */
            if (g->pat_idx < (size_t)wd_n_patterns) {
                if (emit(out, n, wd_patterns[g->pat_idx])) n++;
                g->pat_idx++;
            } else { g->phase = 1; }
            continue;
        }
        if (g->phase == 1) {                                  /* plain words */
            if (!g->files || g->nfiles == 0) { g->phase = 2; continue; }
            if (!g->fp) {
                if (g->file_i >= g->nfiles) { g->phase = 2; continue; }
                g->fp = fopen(g->files[g->file_i], "r");
                if (!g->fp) { g->file_i++; continue; }
            }
            if (!read_line(g->fp, line, sizeof(line))) { fclose(g->fp); g->fp=NULL; g->file_i++; continue; }
            if (g->url_decode) { char d[256]; if (wd_url_decode(line,d,sizeof(d))>=0) { if(emit(out,n,d)) n++; } }
            else if (emit(out, n, line)) n++;
            continue;
        }
        if (g->phase == 2) {                                  /* rules x words */
            if (g->nrules == 0 || !g->files || g->nfiles == 0) { g->phase = 3; continue; }
            if (!g->rword_valid) {
                if (!g->rfp) {
                    if (g->rfile_i >= g->nfiles) { g->phase = 3; continue; }
                    g->rfp = fopen(g->files[g->rfile_i], "r");
                    if (!g->rfp) { g->rfile_i++; continue; }
                }
                if (!read_line(g->rfp, g->rword, sizeof(g->rword))) { fclose(g->rfp); g->rfp=NULL; g->rfile_i++; continue; }
                if (g->url_decode) { char d[256]; if (wd_url_decode(g->rword,d,sizeof(d))>=0) memcpy(g->rword,d,strlen(d)+1); }
                if (!g->rword[0]) continue;
                g->rword_valid = 1; g->rule_i = 0;
            }
            if (g->rule_i < g->nrules) {
                const char *rule = g->rules[g->rule_i++];
                if (wd_rule_apply(rule, g->rword, tmp, sizeof(tmp)))
                    if (emit(out, n, tmp)) n++;
            }
            if (g->rule_i >= g->nrules) g->rword_valid = 0;
            continue;
        }
        if (g->phase == 3) {                                  /* mask */
            if (!g->mask) { g->phase = 4; continue; }
            if (!g->mask_ready) {
                if (wd_mask_init(&g->mask_st, g->mask, g->cs) != 0) { g->phase = 4; continue; }
                g->mask_ready = 1;
            }
            if (wd_mask_next(&g->mask_st, tmp, sizeof(tmp))) { if (emit(out, n, tmp)) n++; }
            else g->phase = 4;
            continue;
        }
        break;                                                /* phase 4: done */
    }
    g->produced += (uint64_t)n;
    pthread_mutex_unlock(&g->lock);
    return n;
}

void wd_candgen_free(wd_candgen *g)
{
    if (g->fp)  { fclose(g->fp);  g->fp=NULL; }
    if (g->rfp) { fclose(g->rfp); g->rfp=NULL; }
    if (g->mask_ready) wd_mask_free(&g->mask_st);
    if (g->lock_init) { pthread_mutex_destroy(&g->lock); g->lock_init = 0; }
}
